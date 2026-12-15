import type { DecodedToken, EvidenceEnvelope, EvidenceState, Policy } from "./types";

export function createEvidence(
  decoded: DecodedToken,
  policy: Policy | null,
  state: EvidenceState,
  checks: EvidenceEnvelope["verification"]["checks"],
): EvidenceEnvelope {
  return {
    schema: "cryptex.evidence/v1",
    analysis_id: crypto.randomUUID(),
    created_at: new Date().toISOString(),
    engine: { name: "cryptex-jwt", version: "1.0" },
    input: { sha256: decoded.inputHash, bytes: decoded.byteLength, retained: false },
    policy: { id: policy?.id ?? "not-selected", revision: String(policy?.revision ?? 0) },
    verification: { state, checks },
    limitations: state === "verified" ? [] : ["Signature authenticity was not established under a selected verification policy."],
  };
}

export function isEvidenceEnvelope(value: unknown): value is EvidenceEnvelope {
  if (!value || typeof value !== "object") return false;
  const envelope = value as Partial<EvidenceEnvelope>;
  const verification = envelope.verification;
  if (!verification) return false;
  return envelope.schema === "cryptex.evidence/v1" &&
    typeof envelope.analysis_id === "string" &&
    typeof envelope.created_at === "string" &&
    envelope.engine?.name === "cryptex-jwt" &&
    typeof envelope.engine.version === "string" &&
    typeof envelope.input?.sha256 === "string" &&
    typeof envelope.input.bytes === "number" &&
    envelope.input.retained === false &&
    typeof envelope.policy?.id === "string" &&
    typeof envelope.policy.revision === "string" &&
    ["verified", "not_verified", "failed", "advisory"].includes(verification.state) &&
    Array.isArray(verification.checks) &&
    verification.checks.every((check) =>
      typeof check.id === "string" &&
      ["verified", "not_verified", "failed", "advisory"].includes(check.outcome) &&
      (check.evidence === undefined || typeof check.evidence === "string")) &&
    Array.isArray(envelope.limitations);
}
