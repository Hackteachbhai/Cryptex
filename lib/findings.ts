import type { DecodedToken, Finding, Policy, Severity } from "./types";

const SENSITIVE = /password|secret|api[_-]?key|ssn|credit[_-]?card|private[_-]?key|token/i;
const severityWeights: Record<Severity, number> = { Critical: 40, High: 25, Medium: 15, Low: 5 };

export function calculateFindings(decoded: DecodedToken, policy: Policy | null, secret?: string): Finding[] {
  const { header, payload, inputHash } = decoded;
  const now = Math.floor(Date.now() / 1000);
  const policyId = policy?.id ?? "not-selected";
  const findings: Finding[] = [];
  const add = (id: string, severity: Severity, evidence: string, explanation: string, impact: string, remediation: string) => {
    findings.push({
      id, severity, weight: severityWeights[severity], evidence, explanation, impact, remediation,
      inputHash, policyId, outcome: "advisory",
    });
  };

  if (header.alg === "none") add("JWT-ALG-001", "Critical", "header.alg=none", "Unsigned tokens have no cryptographic integrity.", "Claims can be changed without detection.", "Reject alg:none for all trusted verification workflows.");
  if (policy && typeof header.alg === "string" && !policy.algorithms.some((algorithm) => algorithm === header.alg)) {
    add("JWT-ALG-003", "High", `header.alg=${header.alg}; policy=${policy.id}`, "The token algorithm is not included in the selected policy allowlist.", "A verifier that ignores policy boundaries can accept an unintended signing method.", "Add only the intended algorithm to policy and refuse tokens that declare anything else.");
  }
  if (header.alg && !["none", "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "EdDSA"].includes(String(header.alg))) {
    add("JWT-ALG-002", "High", `header.alg=${String(header.alg)}`, "The token declares an unsupported algorithm.", "Different verifier behavior can undermine trust decisions.", "Use an explicit policy allowlist of supported algorithms.");
  }
  if (String(header.alg ?? "").startsWith("HS") && secret !== undefined && secret.length > 0 && new TextEncoder().encode(secret).length < 32) {
    add("JWT-KEY-001", "High", `HMAC key length=${new TextEncoder().encode(secret).length} bytes`, "The supplied HMAC secret is shorter than 256 bits.", "Short secrets are more susceptible to offline guessing.", "Use a randomly generated secret with at least 32 bytes of entropy.");
  }
  const algorithm = String(header.alg ?? "");
  const publicKeyAlgorithm = algorithm.startsWith("RS") || algorithm.startsWith("ES") || algorithm === "EdDSA";
  if (secret && ((algorithm.startsWith("HS") && secret.includes("-----BEGIN PUBLIC KEY-----")) ||
    (publicKeyAlgorithm && !secret.includes("-----BEGIN PUBLIC KEY-----")))) {
    add("JWT-KEY-002", "High", `header.alg=${String(header.alg)}; supplied key type does not match`, "The selected key material is the wrong type for the token algorithm.", "Algorithm/key confusion can cause verification bypasses or false rejection.", "Bind the key type to a policy-approved algorithm and refuse mismatched key material.");
  }
  if (decoded.signature.length === 0) add("JWT-SIG-001", "Critical", "signature segment is empty", "The token contains no signature bytes.", "The token can be modified without a signature check.", "Do not trust unsigned tokens; require a permitted signature algorithm.");
  if (payload.exp === undefined) add("JWT-CLAIM-001", "Medium", "payload.exp is missing", "The token has no expiration claim.", "A copied token may remain usable indefinitely.", "Require exp and use a short token lifetime.");
  else if (typeof payload.exp === "number") {
    if (payload.exp < now) add("JWT-CLAIM-002", "Medium", `exp=${payload.exp}; now=${now}`, "The token is expired.", "Expired credentials must not be accepted.", "Issue a fresh token and enforce expiration during verification.");
    if (typeof payload.iat === "number" && payload.exp - payload.iat > 31_536_000) add("JWT-CLAIM-003", "Low", `lifetime=${payload.exp - payload.iat} seconds`, "The declared token lifetime exceeds one year.", "Long-lived bearer tokens extend the exposure window.", "Reduce the maximum lifetime to the shortest practical duration.");
  }
  if (payload.iat === undefined) add("JWT-CLAIM-004", "Low", "payload.iat is missing", "The token has no issued-at claim.", "Creation time and token age cannot be evaluated.", "Include iat and validate it against policy.");
  else if (typeof payload.iat === "number" && payload.iat > now + (policy?.clockSkew ?? 60)) add("JWT-CLAIM-005", "Medium", `iat=${payload.iat}; now=${now}`, "The issued-at claim is in the future.", "Clock anomalies or crafted claims may bypass time expectations.", "Reject future iat values beyond the configured clock skew.");
  const collectSensitive = (value: unknown, prefix = ""): string[] => {
    if (!value || typeof value !== "object") return [];
    return Object.entries(value).flatMap(([key, child]) => {
      const path = prefix ? `${prefix}.${key}` : key;
      return [...(SENSITIVE.test(key) ? [path] : []), ...collectSensitive(child, path)];
    });
  };
  const sensitiveKeys = collectSensitive(payload);
  if (sensitiveKeys.length) add("JWT-DATA-001", "High", `sensitive claim names=${sensitiveKeys.join(", ")}`, "The payload contains claim names associated with sensitive data.", "JWT payloads are commonly readable by anyone holding the token.", "Avoid placing secrets or personal data in JWT claims.");
  return findings;
}

export function calculateRiskScore(findings: Finding[]) {
  const deductions = findings.reduce((sum, finding) => sum + finding.weight, 0);
  const rawScore = 100 - deductions;
  return { score: Math.min(100, Math.max(0, rawScore)), deductions, rawScore };
}
