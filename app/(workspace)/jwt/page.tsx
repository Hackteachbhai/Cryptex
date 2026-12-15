"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useWorkspace } from "@/store/workspace";
import { decodeJwt, bytesToHex, utf8ByteLength } from "@/lib/decode";
import { calculateFindings, calculateRiskScore } from "@/lib/findings";
import { createEvidence } from "@/lib/evidence";
import { validateVaultKey, verifyJwtSignature, VerificationRefusal } from "@/lib/verify";
import { createSample, SAMPLE_TOKENS } from "@/lib/samples";
import { SUPPORTED_ALGORITHMS, type Algorithm, type DecodedToken, type EvidenceState, type Policy } from "@/lib/types";
import { EvidencePanel, KeyVaultPanel, PolicyPanel, SettingsPanel } from "@/components/WorkspacePanels";
import { decryptWorkspace, encryptWorkspace, encryptedWorkspaceExists, readEncryptedWorkspace, removeEncryptedWorkspace, writeEncryptedWorkspace } from "@/lib/retention";
import type { WorkspaceSnapshot } from "@/store/workspace";

type Tab = "Analyze" | "Evidence" | "Policies" | "Key vault";
type AnalysisStatus = "NOT RUN" | "DECODING" | "DECODED · NOT VERIFIED" | "VERIFYING" | "VERIFIED" | "FAILED" | "NOT VERIFIED";

const stateColor: Record<AnalysisStatus, string> = {
  "NOT RUN": "muted", DECODING: "blue", "DECODED · NOT VERIFIED": "amber", VERIFYING: "blue",
  VERIFIED: "green", FAILED: "red", "NOT VERIFIED": "amber",
};

function pretty(value: unknown) {
  return JSON.stringify(value, null, 2);
}

function relativeTime(timestamp: unknown, now = Math.floor(Date.now() / 1000)) {
  if (typeof timestamp !== "number") return "Missing";
  const delta = timestamp - now;
  const absolute = Math.abs(delta);
  const amount = absolute >= 3600 ? `${Math.floor(absolute / 3600)}h` : absolute >= 60 ? `${Math.floor(absolute / 60)}m` : `${absolute}s`;
  if (delta < 0) return `Expired ${amount} ago`;
  if (delta > 0) return `Valid for ${amount}`;
  return "Expires now";
}

function valueText(value: unknown) {
  return value === undefined ? "Missing" : typeof value === "string" ? value : JSON.stringify(value);
}

function CodeBlock({ value }: { value: string }) {
  const tokens = value.match(/"(?:\\.|[^"\\])*"|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?|\b(?:true|false|null)\b|[{}[\],:]/g) ?? [value];
  let cursor = 0;
  return <pre className="code-block"><code>{tokens.map((part, index) => {
    const position = value.indexOf(part, cursor);
    const before = value.slice(cursor, position);
    cursor = position + part.length;
    const remaining = value.slice(cursor);
    const kind = part.startsWith('"') ? /^\s*:/.test(remaining) ? "json-key" : "json-string" :
      /^(true|false|null)$/.test(part) ? "json-literal" : /^[\d-]/.test(part) ? "json-number" : "json-punctuation";
    return <span key={`${index}-${position}`}>{before}<span className={kind}>{part}</span></span>;
  })}{value.slice(cursor)}</code></pre>;
}

function Disclosure({ title, children, defaultOpen = true }: { title: string; children: React.ReactNode; defaultOpen?: boolean }) {
  return <details className="disclosure" open={defaultOpen}><summary>{title}<span>⌄</span></summary>{children}</details>;
}

function TokenInput({ token, onChange, onClear, maxBytes, onSample }: {
  token: string; onChange: (value: string) => void; onClear: () => void; maxBytes: number; onSample: (label: string) => Promise<void> | void;
}) {
  const [loadingSample, setLoadingSample] = useState(false);
  const bytes = utf8ByteLength(token);
  const segments = token ? token.split(".").length : 0;
  const segmentLabel = token ? segments === 3 ? "3 segments ✓" : `Invalid: expected 3 segments, got ${segments}` : "Waiting for token";
  return (
    <section className="card token-card" aria-labelledby="token-input-title">
      <div className="section-heading">
        <div className="section-number">01</div>
        <div><h2 id="token-input-title">Token input</h2><p>Paste a compact JWT. Decode runs locally as you type.</p></div>
        <div className="heading-actions">
          <label className="sr-only" htmlFor="sample-token">Load a sample token</label>
          <select id="sample-token" defaultValue="" disabled={loadingSample} onChange={async (event) => {
            const label = event.target.value;
            event.currentTarget.value = "";
            if (!label) return;
            setLoadingSample(true);
            try { await onSample(label); } finally { setLoadingSample(false); }
          }}>
            <option value="">{loadingSample ? "Generating sample…" : "Load sample…"}</option>
            {SAMPLE_TOKENS.map((sample) => <option key={sample.label} value={sample.label}>{sample.label}</option>)}
          </select>
          <button type="button" className="button button-quiet" onClick={onClear}>Clear</button>
        </div>
      </div>
      <label className="sr-only" htmlFor="jwt-token">JWT token</label>
      <textarea id="jwt-token" className="token-editor" spellCheck={false} autoCapitalize="off" autoCorrect="off"
        placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyIn0.signature"
        value={token} onChange={(event) => onChange(event.target.value)} />
      <div className="token-meta">
        <span className={bytes > maxBytes ? "text-red" : ""}>{bytes.toLocaleString()} / {maxBytes.toLocaleString()} bytes</span>
        <span className={token && segments !== 3 ? "text-red" : ""}>{segmentLabel}</span>
        <span className="local-hint"><i /> Processed in this browser</span>
      </div>
      {bytes > maxBytes && <p className="inline-error" role="alert">TOKEN_SIZE_LIMIT: token exceeds {maxBytes} bytes and will not be decoded.</p>}
    </section>
  );
}

function HeaderCard({ decoded, allowedAlgorithms }: { decoded: DecodedToken; allowedAlgorithms: Algorithm[] }) {
  const algorithm = String(decoded.header.alg ?? "missing");
  const supported = allowedAlgorithms.includes(algorithm as Algorithm);
  const warnings = [
    algorithm === "none" && "alg: none detected — CRITICAL",
  ].filter(Boolean) as string[];
  return (
    <Disclosure title="1  Header">
      <div className="json-grid">
        <div><div className="subheading">Decoded JSON</div><CodeBlock value={pretty(decoded.header)} /></div>
        <div className="header-facts">
          <div className="fact-row"><span>alg</span><strong className={algorithm === "none" || !supported ? "text-red" : "text-green"}>{algorithm}</strong></div>
          {(["typ", "kid", "cty"] as const).map((field) => <div className="fact-row" key={field}><span>{field}</span><strong>{valueText(decoded.header[field])}</strong></div>)}
          {warnings.map((warning) => <div className="warning-line" key={warning}>{warning}</div>)}
        </div>
      </div>
      <div className="raw-row"><div><span className="subheading">Raw header · Base64URL</span><code>{decoded.headerSegment}</code></div><div><span className="subheading">Signature · Base64URL</span><code>{decoded.signatureSegment || "empty signature"}</code></div><div><span className="subheading">Signature · hex</span><code>{bytesToHex(decoded.signature) || "empty signature"}</code></div></div>
    </Disclosure>
  );
}

function PayloadCard({ decoded, policy, verified }: { decoded: DecodedToken; policy: Policy | null; verified: boolean }) {
  const payload = decoded.payload;
  const now = Math.floor(Date.now() / 1000);
  const claimRows = [
    ["exp", relativeTime(payload.exp, now)],
    ["iat", typeof payload.iat !== "number" ? "Missing" : payload.iat > now + (policy?.clockSkew ?? 60) ? "Issued in future (suspicious)" : `${Math.max(0, Math.floor((now - payload.iat) / 60))}m ago`],
    ["nbf", typeof payload.nbf !== "number" ? "Missing" : payload.nbf > now + (policy?.clockSkew ?? 60) ? "Not yet valid" : "Valid"],
    ["iss", `${valueText(payload.iss)}${policy?.issuer ? (payload.iss === policy.issuer ? " · matches policy" : " · issuer mismatch") : ""}`],
    ["aud", `${valueText(payload.aud)}${policy?.audience ? ((Array.isArray(payload.aud) ? payload.aud : [payload.aud]).includes(policy.audience) ? " · matches policy" : " · audience mismatch") : ""}`],
    ["sub", valueText(payload.sub)],
    ["jti", valueText(payload.jti)],
  ];
  const sensitive = Object.keys(payload).filter((key) => /password|secret|api[_-]?key|ssn|credit[_-]?card|private[_-]?key|token/i.test(key));
  return (
    <Disclosure title="2  Payload">
      {!verified && <div className="notice-banner">Claim check only — signature not verified</div>}
      <div className="json-grid">
        <div><div className="subheading">Decoded JSON</div><CodeBlock value={pretty(payload)} /></div>
        <div className="claims-wrap"><div className="subheading">Registered claims</div><table className="claims-table"><tbody>
          {claimRows.map(([name, value]) => <tr key={name}><th scope="row">{name}</th><td className={/Expired|future|mismatch|Not yet/i.test(value) ? "text-red" : value === "Missing" ? "text-amber" : ""}>{value}</td></tr>)}
        </tbody></table>
          {sensitive.length > 0 && <div className="warning-line">Sensitive claim names detected: {sensitive.join(", ")}</div>}
        </div>
      </div>
    </Disclosure>
  );
}

function SignatureCard({ token, decoded, policy, keyInput, setKeyInput, onVerify, verification, status, algorithm, setAlgorithm }: {
  token: string; decoded: DecodedToken; policy: Policy | null; keyInput: string; setKeyInput: (key: string) => void;
  onVerify: () => void; verification: { state: EvidenceState; message: string; thumbprint?: string }; status: AnalysisStatus;
  algorithm: Algorithm | ""; setAlgorithm: (algorithm: Algorithm | "") => void;
}) {
  const [keyError, setKeyError] = useState("");
  const alg = String(decoded.header.alg ?? "");
  const selected = (SUPPORTED_ALGORITHMS as readonly string[]).includes(alg) ? alg as Algorithm : null;
  const allowed = policy?.algorithms ?? [];
  return (
    <Disclosure title="3  Signature · cryptographic verification">
      <div className="signature-controls">
        <label htmlFor="key-input">Verification key <span>{selected?.startsWith("HS") ? "Shared secret" : "PEM public key"}</span></label>
        <textarea id="key-input" className="key-editor" value={keyInput} onChange={(event) => {
          if (/-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/.test(event.target.value)) {
            setKeyError("Private keys are not accepted or retained. Paste a public key only.");
            return;
          }
          setKeyError("");
          setKeyInput(event.target.value);
        }}
          placeholder={selected?.startsWith("HS") ? "Paste the HMAC secret here…" : "-----BEGIN PUBLIC KEY-----"} spellCheck={false} />
        {keyError && <p className="inline-error" role="alert">{keyError}</p>}
        {selected?.startsWith("HS") && keyInput && utf8ByteLength(keyInput) < 32 && <div className="warning-line">HS256 with secret under 32 bytes — HIGH</div>}
        <div className="key-toolbar">
          <label htmlFor="signature-algorithm">Algorithm</label>
          <select id="signature-algorithm" value={algorithm} disabled={!policy} onChange={(event) => setAlgorithm(event.target.value as Algorithm | "")}>
            <option value="">Auto-detect {selected ? `· ${selected}` : "· unsupported header"}</option>
            {allowed.map((item) => <option value={item} key={item}>{item} · explicit</option>)}
          </select>
          <span className="policy-hint">{policy ? `Allowed: ${allowed.join(", ") || "none"}` : "Select a policy to enable verification"}</span>
          <button type="button" className="button button-primary" disabled={!token || !keyInput.trim() || !policy || !(algorithm || selected) || status === "VERIFYING"} onClick={onVerify}>
            {status === "VERIFYING" ? "Verifying…" : "Verify signature"}
          </button>
        </div>
      </div>
      {!policy && <p className="inline-warning">Decode-only mode. Select a verification policy before verifying.</p>}
      {policy && !algorithm && selected && <p className="inline-warning">Auto-detected from the untrusted token header. The selected policy allowlist and exact header match are still enforced.</p>}
      <div className={`result-box result-${verification.state}`} role="status" aria-live="polite">
        <span className="result-dot" />
        <div><strong>{verification.state.replace("_", " ").toUpperCase()}</strong><p>{verification.message}</p>
          {verification.thumbprint && <code>Key SHA-256: {verification.thumbprint}</code>}</div>
      </div>
    </Disclosure>
  );
}

function FindingsList({ findings }: { findings: ReturnType<typeof calculateFindings> }) {
  return <section className="card findings-card"><div className="panel-title"><div><span className="eyebrow">01 / 03</span><h2>Security findings</h2></div><span className="count-pill">{findings.length} findings</span></div>
    {findings.length === 0 ? <p className="quiet-text">No findings from the current heuristic checks.</p> : findings.map((finding) =>
      <article className="finding" key={finding.id}><div className="finding-top"><code>{finding.id}</code><span className={`severity severity-${finding.severity.toLowerCase()}`}>{finding.severity}</span></div>
        <p>{finding.explanation}</p><div className="finding-evidence"><strong>Evidence:</strong> {finding.evidence}</div>
        <div className="finding-detail"><span><strong>Impact</strong>{finding.impact}</span><span><strong>Remediation</strong>{finding.remediation}</span></div>
        <div className="finding-foot">Input SHA-256 {finding.inputHash.slice(0, 16)}… · Policy {finding.policyId} · ADVISORY</div>
      </article>)}
  </section>;
}

function RiskScore({ findings }: { findings: ReturnType<typeof calculateFindings> }) {
  const { score, deductions, rawScore } = calculateRiskScore(findings);
  return <section className="card risk-card"><div className="eyebrow">RISK MODEL</div><div className="risk-score">{score}<span>/100</span></div>
    <p>Heuristic Risk Score <span className="quiet-text">(not a formal security assessment)</span></p>
    <div className="risk-meter"><span style={{ width: `${score}%` }} /></div>
    <div className="formula">100 − {deductions} = {rawScore} → clamp 0–100 = <strong>{score}</strong></div>
    <div className="formula-weights">Critical 40 · High 25 · Medium 15 · Low 5</div>
    {findings.map((item) => <div className="deduction" key={item.id}><code>{item.id}</code><span>−{item.weight}</span></div>)}
  </section>;
}

export default function JwtWorkspace() {
  const {
    token, setToken, keyInput, setKeyInput, policy, policies, setPolicy, selectPolicy,
    evidence, addEvidence, vault, addVaultKey, removeVaultKey, maxBytes, setMaxBytes,
    clockSkew, setClockSkew, defaultAlgorithms, setDefaultAlgorithms, hydrate, theme, toggleTheme, clear,
  } = useWorkspace();
  const [tab, setTab] = useState<Tab>("Analyze");
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [decoded, setDecoded] = useState<DecodedToken | null>(null);
  const [status, setStatus] = useState<AnalysisStatus>("NOT RUN");
  const [decodeError, setDecodeError] = useState("");
  const [verification, setVerification] = useState<{ state: EvidenceState; message: string; thumbprint?: string }>({
    state: "not_verified", message: "A key and selected policy are required. No signature check has run.",
  });
  const [algorithm, setAlgorithm] = useState<Algorithm | "">("");
  const [online, setOnline] = useState(true);
  const [sampleError, setSampleError] = useState("");
  const [refreshCounter, setRefreshCounter] = useState(0);
  const [persistenceEnabled, setPersistenceEnabled] = useState(false);
  const [storageLocked, setStorageLocked] = useState(false);
  const [vaultPassphrase, setVaultPassphrase] = useState("");
  const [unlockPassphrase, setUnlockPassphrase] = useState("");
  const [retentionError, setRetentionError] = useState("");
  const [unlockError, setUnlockError] = useState("");
  const [retentionSaving, setRetentionSaving] = useState(false);
  const [unlocking, setUnlocking] = useState(false);
  const verificationRun = useRef(0);

  useEffect(() => {
    const updateOnline = () => setOnline(navigator.onLine);
    updateOnline();
    window.addEventListener("online", updateOnline);
    window.addEventListener("offline", updateOnline);
    return () => {
      window.removeEventListener("online", updateOnline);
      window.removeEventListener("offline", updateOnline);
    };
  }, []);

  useEffect(() => {
    try { setStorageLocked(encryptedWorkspaceExists()); }
    catch { setRetentionError("Browser storage is unavailable; encrypted persistence cannot be enabled."); }
  }, []);

  useEffect(() => {
    if (!persistenceEnabled || !vaultPassphrase) return;
    let cancelled = false;
    setRetentionSaving(true);
    const timer = window.setTimeout(async () => {
      try {
        const snapshot: WorkspaceSnapshot = {
          token, keyInput, policy, policies, evidence, vault, maxBytes, clockSkew, defaultAlgorithms,
        };
        const encrypted = await encryptWorkspace(snapshot, vaultPassphrase);
        if (!cancelled) {
          writeEncryptedWorkspace(encrypted);
          setRetentionError("");
          setRetentionSaving(false);
        }
      } catch {
        if (!cancelled) {
          setRetentionError("Encrypted workspace could not be saved.");
          setRetentionSaving(false);
        }
      }
    }, 350);
    return () => { cancelled = true; window.clearTimeout(timer); };
  }, [persistenceEnabled, vaultPassphrase, token, keyInput, policy, policies, evidence, vault, maxBytes, clockSkew, defaultAlgorithms]);

  const resetAnalysis = useCallback(() => {
    verificationRun.current += 1;
    clear();
    setDecoded(null);
    setStatus("NOT RUN");
    setDecodeError("");
    setVerification({ state: "not_verified", message: "A key and selected policy are required. No signature check has run." });
    setAlgorithm("");
  }, [clear]);

  useEffect(() => {
    const decodeRun = ++verificationRun.current;
    if (!token) {
      setDecoded(null); setDecodeError(""); setStatus("NOT RUN");
      setVerification({ state: "not_verified", message: "A key and selected policy are required. No signature check has run." });
      setAlgorithm("");
      return;
    }
    setStatus("DECODING");
    setDecoded(null);
    setVerification({ state: "not_verified", message: "Decoding locally. Signature verification has not run." });
    const timer = window.setTimeout(async () => {
      setDecodeError("");
      try {
        const result = await decodeJwt(token, maxBytes);
        if (verificationRun.current !== decodeRun) return;
        setDecoded(result);
        const headerAlg = String(result.header.alg ?? "");
        setAlgorithm("");
        const nextState: EvidenceState = "not_verified";
        setVerification({ state: nextState, message: "Decoded successfully. Cryptographic signature verification has not run." });
        setStatus("DECODED · NOT VERIFIED");
        addEvidence(createEvidence(result, policy, nextState, [{ id: "JWT-DECODE-001", outcome: "advisory", evidence: "Header and payload decoded locally; signature not verified." }]));
      } catch (error) {
        if (verificationRun.current !== decodeRun) return;
        setDecoded(null);
        const message = error instanceof Error ? error.message : "Unable to decode token.";
        setDecodeError(message);
        setStatus("NOT VERIFIED");
        setVerification({ state: "not_verified", message });
      }
    }, 300);
    return () => window.clearTimeout(timer);
  }, [token, maxBytes, policy, addEvidence, refreshCounter]);

  const findings = useMemo(() => decoded ? calculateFindings(decoded, policy, keyInput) : [], [decoded, policy, keyInput]);
  const exportEvidence = useCallback(() => {
    if (evidence.length === 0) return;
    const blob = new Blob([JSON.stringify(evidence, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url; anchor.download = "cryptex-evidence.json"; anchor.click();
    URL.revokeObjectURL(url);
  }, [evidence]);

  const doVerify = useCallback(async () => {
    const headerAlgorithm = String(decoded?.header.alg ?? "");
    const verifyAlgorithm: Algorithm | "" = algorithm || (
      (SUPPORTED_ALGORITHMS as readonly string[]).includes(headerAlgorithm) ? headerAlgorithm as Algorithm : ""
    );
    if (!decoded || !policy || !keyInput.trim() || !verifyAlgorithm) return;
    const runId = ++verificationRun.current;
    setStatus("VERIFYING");
    setVerification({ state: "not_verified", message: "Verification is running locally…" });
    try {
      const signatureOk = await verifyJwtSignature(token, verifyAlgorithm, keyInput, policy.algorithms, maxBytes);
      if (verificationRun.current !== runId) return;
      if (!signatureOk) {
        setStatus("FAILED");
        setVerification({ state: "failed", message: "Signature verification failed." });
        addEvidence(createEvidence(decoded, policy, "failed", [{ id: "JWT-SIGNATURE-001", outcome: "failed", evidence: "Signature check returned no match." }]));
        return;
      }
      const claimsValid =
        (!policy.issuer || decoded.payload.iss === policy.issuer) &&
        (!policy.audience || (Array.isArray(decoded.payload.aud) ? decoded.payload.aud.includes(policy.audience) : decoded.payload.aud === policy.audience)) &&
        typeof decoded.payload.exp === "number" &&
        typeof decoded.payload.iat === "number" &&
        decoded.payload.exp > decoded.payload.iat &&
        decoded.payload.exp + policy.clockSkew >= Math.floor(Date.now() / 1000) &&
        (decoded.payload.nbf === undefined || (typeof decoded.payload.nbf === "number" && decoded.payload.nbf - policy.clockSkew <= Math.floor(Date.now() / 1000))) &&
        (typeof decoded.payload.iat !== "number" || decoded.payload.iat - policy.clockSkew <= Math.floor(Date.now() / 1000)) &&
        (typeof decoded.payload.iat !== "number" || decoded.payload.exp - decoded.payload.iat <= policy.maxLifetime);
      if (!claimsValid) {
        setStatus("FAILED");
        setVerification({ state: "failed", message: "Signature matched, but one or more required policy claims failed." });
        addEvidence(createEvidence(decoded, policy, "failed", [
          { id: "JWT-SIGNATURE-001", outcome: "verified", evidence: "Cryptographic signature matched." },
          { id: "JWT-CLAIMS-001", outcome: "failed", evidence: "Issuer, audience, required time claims, or lifetime did not meet policy." },
        ]));
        return;
      }
      const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(keyInput)));
      if (verificationRun.current !== runId) return;
      const thumbprint = [...digest].map((byte) => byte.toString(16).padStart(2, "0")).join("").slice(0, 16);
      setStatus("VERIFIED");
      setVerification({ state: "verified", message: `Signature verified under policy ${policy.id}.`, thumbprint });
      addEvidence(createEvidence(decoded, policy, "verified", [
        { id: "JWT-SIGNATURE-001", outcome: "verified", evidence: "Cryptographic signature matched the supplied key." },
        { id: "JWT-CLAIMS-001", outcome: "verified", evidence: "Required issuer, audience, and time checks passed." },
      ]));
    } catch (error) {
      if (verificationRun.current !== runId) return;
      const message = error instanceof VerificationRefusal ? error.message : "Signature verification failed.";
      const state: EvidenceState = error instanceof VerificationRefusal ? "not_verified" : "failed";
      setStatus(state === "failed" ? "FAILED" : "NOT VERIFIED");
      setVerification({ state, message });
      addEvidence(createEvidence(decoded, policy, state, [{ id: error instanceof VerificationRefusal ? "JWT-POLICY-001" : "JWT-SIGNATURE-001", outcome: state, evidence: message }]));
    }
  }, [decoded, policy, keyInput, algorithm, token, maxBytes, addEvidence]);

  const onSavePolicy = (nextPolicy: Policy) => {
    verificationRun.current += 1;
    setPolicy(nextPolicy);
    setStatus(decoded ? "DECODED · NOT VERIFIED" : "NOT RUN");
    setVerification({ state: "not_verified", message: "Policy changed. Run verification again." });
    setTab("Analyze");
  };
  const updateKeyInput = (value: string) => {
    verificationRun.current += 1;
    setKeyInput(value);
    if (decoded && (status === "VERIFIED" || status === "FAILED")) {
      setStatus("DECODED · NOT VERIFIED");
      setVerification({ state: "not_verified", message: "Verification key changed. Run verification again." });
    }
  };
  const updateAlgorithm = (value: Algorithm | "") => {
    verificationRun.current += 1;
    setAlgorithm(value);
    if (decoded && (status === "VERIFIED" || status === "FAILED")) {
      setStatus("DECODED · NOT VERIFIED");
      setVerification({ state: "not_verified", message: "Verification algorithm changed. Run verification again." });
    }
  };
  const unlockStorage = async (event: React.FormEvent) => {
    event.preventDefault();
    setUnlocking(true);
    try {
      const serialized = readEncryptedWorkspace();
      if (!serialized) throw new Error("Missing encrypted data.");
      const snapshot = await decryptWorkspace<WorkspaceSnapshot>(serialized, unlockPassphrase);
      if (typeof snapshot.token !== "string" || !Array.isArray(snapshot.evidence) || !Array.isArray(snapshot.policies)) {
        throw new Error("Invalid encrypted data.");
      }
      hydrate(snapshot);
      setVaultPassphrase(unlockPassphrase);
      setPersistenceEnabled(true);
      setStorageLocked(false);
      setUnlockPassphrase("");
      setUnlockError("");
    } catch {
      setUnlockError("Unable to unlock. Check the passphrase or remove the encrypted local copy.");
    } finally {
      setUnlocking(false);
    }
  };
  const enableEncryptedPersistence = (passphrase: string) => {
    setVaultPassphrase(passphrase);
    setPersistenceEnabled(true);
    setRetentionError("");
  };
  const disableEncryptedPersistence = () => {
    removeEncryptedWorkspace();
    setPersistenceEnabled(false);
    setVaultPassphrase("");
    setRetentionError("");
    setRetentionSaving(false);
  };
  const onAddKey = async (input: Omit<Parameters<typeof addVaultKey>[0], "id" | "thumbprint">) => {
    await validateVaultKey(input.type, input.value);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input.value)));
    const thumbprint = [...digest].map((byte) => byte.toString(16).padStart(2, "0")).join("").slice(0, 16);
    addVaultKey({ ...input, id: crypto.randomUUID(), thumbprint });
  };

  return (
    <main className={`app-shell theme-${theme}`}>
      <header className="topbar">
        <a className="brand" href="/jwt" aria-label="CRYPTEX security workspace home"><span className="brand-mark">C</span><span>CRYPTEX</span><small>Security workspace</small></a>
        <nav className="top-nav" aria-label="Workspace navigation">
          {(["Analyze", "Evidence", "Policies", "Key vault"] as Tab[]).map((item) => <button key={item} className={tab === item ? "nav-link active" : "nav-link"} onClick={() => setTab(item)}>
            {item}{item === "Analyze" && <span className="nav-count">1</span>}{item === "Evidence" && <span className="nav-count">{evidence.length}</span>}
          </button>)}
        </nav>
        <div className="topbar-right"><div className="local-status"><span className="status-pulse" />Local analysis · {online ? "Online" : "Offline"} <span>— No remote analysis requests</span></div>
          <button className="icon-button" aria-label="Open settings" onClick={() => setSettingsOpen(true)}>⚙</button></div>
      </header>

      <div className="workspace">
        {tab === "Analyze" && <div className="workspace-grid">
          <div className="main-column">
            <div className="page-title-row"><div><div className="eyebrow">ANALYSIS WORKSPACE</div><h1>JWT Inspector <button type="button" className="title-spark" aria-label="Re-run local analysis" title="Re-run local analysis" onClick={() => setRefreshCounter((value) => value + 1)}>↻</button></h1><p>Decode locally. Verify explicitly. Preserve evidence.</p></div>
              <button type="button" className="button button-primary" onClick={exportEvidence} disabled={!evidence.length}>Export evidence <span>↓</span></button></div>
            <TokenInput token={token} onChange={setToken} onClear={resetAnalysis} maxBytes={maxBytes} onSample={async (label) => {
              setSampleError("");
              try {
                const sample = await createSample(label);
                setToken(sample.token);
                if (sample.key) setKeyInput(sample.key);
              } catch {
                setSampleError("Could not create the local cryptographic sample in this browser.");
              }
            }} />
            {sampleError && <p className="inline-error" role="alert">{sampleError}</p>}
            <section className="card analysis-card">
              <div className="analysis-heading"><div><div className="section-number">02</div><div><h2>Analysis</h2><p>Decode and cryptographic verification are separate stages.</p></div></div>
                <span className={`state-badge state-${stateColor[status]}`}>{status}</span>
              </div>
              {decodeError && <p className="inline-error" role="alert">{decodeError}</p>}
              {!decoded ? <div className="empty-state"><span className="empty-icon">{"{ }"}</span><div><strong>{token ? "Analysis unavailable" : "Waiting for token"}</strong><p>{token ? "Correct the input above to continue." : "Decoded header and payload will appear here."}</p></div></div> :
                <div className="analysis-stages">
                  <HeaderCard decoded={decoded} allowedAlgorithms={policy?.algorithms ?? defaultAlgorithms} />
                  <PayloadCard decoded={decoded} policy={policy} verified={verification.state === "verified"} />
                  <SignatureCard token={token} decoded={decoded} policy={policy} keyInput={keyInput} setKeyInput={updateKeyInput} onVerify={doVerify} verification={verification} status={status} algorithm={algorithm} setAlgorithm={updateAlgorithm} />
                </div>}
            </section>
          </div>
          <aside className="side-column"><RiskScore findings={findings} /><FindingsList findings={findings} /></aside>
          <footer className="workspace-footer"><span>ENGINE <strong>Cryptex JWT 1.0</strong></span><span>POLICY <strong>{policy ? `${policy.id} · rev ${policy.revision}` : "Not selected"}</strong></span><span>MODE <strong>LOCAL ONLY</strong></span></footer>
        </div>}
        {tab === "Evidence" && <EvidencePanel evidence={evidence} onExport={exportEvidence} />}
        {tab === "Policies" && <PolicyPanel policies={policies} selected={policy} onSave={onSavePolicy} onSelect={(id) => {
          verificationRun.current += 1;
          selectPolicy(id);
          setStatus(decoded ? "DECODED · NOT VERIFIED" : "NOT RUN");
          setVerification({ state: "not_verified", message: "Policy changed. Run verification again." });
        }} defaultSkew={clockSkew} defaultAlgorithms={defaultAlgorithms} />}
        {tab === "Key vault" && <KeyVaultPanel keys={vault} onAdd={onAddKey} onDelete={removeVaultKey} onUse={(value) => { updateKeyInput(value); setTab("Analyze"); }} />}
      </div>
      {settingsOpen && <SettingsPanel maxBytes={maxBytes} clockSkew={clockSkew} theme={theme} defaultAlgorithms={defaultAlgorithms}
        setDefaultAlgorithms={setDefaultAlgorithms} setMaxBytes={setMaxBytes} setClockSkew={setClockSkew} toggleTheme={toggleTheme}
        evidenceCount={evidence.length} onClose={() => setSettingsOpen(false)} onClear={resetAnalysis}
        persistenceEnabled={persistenceEnabled} onEnableEncrypted={enableEncryptedPersistence}
        onDisableEncrypted={disableEncryptedPersistence} persistenceError={retentionError} persistenceSaving={retentionSaving} />}
      {storageLocked && <div className="modal-backdrop lock-backdrop"><section className="settings-modal lock-modal" role="dialog" aria-modal="true" aria-labelledby="unlock-title">
        <div className="panel-title"><div><span className="eyebrow">ENCRYPTED LOCAL VAULT</span><h2 id="unlock-title">Unlock saved workspace</h2></div></div>
        <p className="quiet-text">Your encrypted workspace is stored on this device. Enter its passphrase to decrypt it locally.</p>
        <form onSubmit={unlockStorage}><label className="sr-only" htmlFor="unlock-passphrase">Vault passphrase</label>
          <input id="unlock-passphrase" type="password" autoComplete="current-password" value={unlockPassphrase} onChange={(event) => setUnlockPassphrase(event.target.value)} placeholder="Vault passphrase" />
          {unlockError && <p className="inline-error" role="alert">{unlockError}</p>}
          <div className="setting-actions"><button type="submit" className="button button-primary" disabled={unlocking}>{unlocking ? "Decrypting locally…" : "Unlock locally"}</button></div>
        </form>
        <button className="danger-link remove-encrypted" onClick={() => { removeEncryptedWorkspace(); setStorageLocked(false); setUnlockError(""); }}>Delete encrypted local copy</button>
      </section></div>}
    </main>
  );
}
