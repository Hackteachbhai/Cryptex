"use client";

import { useState } from "react";
import { SUPPORTED_ALGORITHMS, type Algorithm, type EvidenceEnvelope, type Policy, type VaultKey } from "@/lib/types";

function PanelHeader({ eyebrow, title, description, action }: { eyebrow: string; title: string; description: string; action?: React.ReactNode }) {
  return <div className="page-title-row panel-page-title"><div><div className="eyebrow">{eyebrow}</div><h1>{title}</h1><p>{description}</p></div>{action}</div>;
}

export function EvidencePanel({ evidence, onExport }: { evidence: EvidenceEnvelope[]; onExport: () => void }) {
  return <section className="panel-page">
    <PanelHeader eyebrow="LOCAL RECORDS" title="Evidence envelopes" description="Analysis records are generated locally; raw tokens are never retained in an envelope."
      action={<button className="button button-primary" onClick={onExport} disabled={!evidence.length}>Export JSON ↓</button>} />
    {!evidence.length ? <div className="card empty-panel"><span className="empty-icon">{"{ }"}</span><h2>No evidence yet</h2><p>Decode or verify a token to create the first evidence envelope.</p></div> :
      <div className="evidence-list">{evidence.map((entry) => <article className="card evidence-item" key={entry.analysis_id}>
        <div className="evidence-item-top"><div><span className={`state-badge state-${entry.verification.state === "verified" ? "green" : entry.verification.state === "failed" ? "red" : "amber"}`}>{entry.verification.state.replace("_", " ").toUpperCase()}</span><h2>{entry.analysis_id}</h2></div><time>{new Date(entry.created_at).toLocaleString()}</time></div>
        <div className="evidence-meta"><span>Policy <strong>{entry.policy.id} · rev {entry.policy.revision}</strong></span><span>Input <code>{entry.input.sha256.slice(0, 20)}…</code></span><span>{entry.input.bytes.toLocaleString()} bytes · not retained</span></div>
        <details><summary>Inspect envelope JSON</summary><pre className="code-block"><code>{JSON.stringify(entry, null, 2)}</code></pre></details>
      </article>)}</div>}
  </section>;
}

export function PolicyPanel({ policies, selected, onSave, onSelect, defaultSkew, defaultAlgorithms }: {
  policies: Policy[]; selected: Policy | null; onSave: (policy: Policy) => void; onSelect: (id: string) => void; defaultSkew: number; defaultAlgorithms: Algorithm[];
}) {
  const [id, setId] = useState("");
  const [algorithms, setAlgorithms] = useState<Algorithm[]>(defaultAlgorithms);
  const [issuer, setIssuer] = useState("");
  const [audience, setAudience] = useState("");
  const [clockSkew, setClockSkew] = useState(defaultSkew);
  const [maxLifetime, setMaxLifetime] = useState(3600);
  const [error, setError] = useState("");
  const submit = (event: React.FormEvent) => {
    event.preventDefault();
    if (!id.trim()) { setError("Enter a policy ID."); return; }
    if (algorithms.length === 0) { setError("Select at least one allowed algorithm."); return; }
    const previous = policies.find((item) => item.id === id.trim());
    onSave({ id: id.trim(), algorithms, issuer: issuer.trim(), audience: audience.trim(), clockSkew, maxLifetime, revision: (previous?.revision ?? 0) + 1 });
    setError("");
  };
  return <section className="panel-page">
    <PanelHeader eyebrow="LOCAL CONFIGURATION" title="Verification policies" description="Verification stays disabled until you explicitly select a policy." />
    <div className="panel-two-col">
      <form className="card form-card" onSubmit={submit}><div className="panel-title"><div><span className="eyebrow">POLICY EDITOR</span><h2>Create or revise policy</h2></div></div>
        <label>Policy ID<input value={id} onChange={(event) => setId(event.target.value)} placeholder="e.g. payments-api-prod" required /></label>
        <fieldset><legend>Allowed algorithms</legend><div className="algorithm-grid">{SUPPORTED_ALGORITHMS.map((algorithm) => <label className="check-option" key={algorithm}><input type="checkbox" checked={algorithms.includes(algorithm)} onChange={(event) => setAlgorithms(event.target.checked ? [...algorithms, algorithm] : algorithms.filter((item) => item !== algorithm))} />{algorithm}</label>)}</div></fieldset>
        <div className="form-row"><label>Expected issuer<input value={issuer} onChange={(event) => setIssuer(event.target.value)} placeholder="Optional exact issuer" /></label><label>Expected audience<input value={audience} onChange={(event) => setAudience(event.target.value)} placeholder="Optional audience" /></label></div>
        <div className="form-row"><label>Clock skew (seconds)<input type="number" min="0" max="3600" value={clockSkew} onChange={(event) => setClockSkew(Number(event.target.value))} /></label><label>Maximum lifetime (seconds)<input type="number" min="1" value={maxLifetime} onChange={(event) => setMaxLifetime(Number(event.target.value))} /></label></div>
        {error && <p className="inline-error" role="alert">{error}</p>}<button className="button button-primary" type="submit">Save and select policy</button>
      </form>
      <div className="card saved-policies"><div className="panel-title"><div><span className="eyebrow">SAVED IN MEMORY</span><h2>Available policies</h2></div></div>
        {!policies.length ? <p className="quiet-text">No saved policies. Settings are kept in React memory for this session only.</p> : policies.map((item) => <button className={`policy-option ${selected?.id === item.id ? "selected" : ""}`} key={item.id} onClick={() => onSelect(item.id)}>
          <span><strong>{item.id}</strong><small>revision {item.revision} · {item.algorithms.join(", ")}</small></span><span>{selected?.id === item.id ? "Selected ✓" : "Select →"}</span>
        </button>)}
        <div className="notice-banner">Current policy: {selected ? `${selected.id} · revision ${selected.revision}` : "Not selected — decode-only mode"}</div>
      </div>
    </div>
  </section>;
}

export function KeyVaultPanel({ keys, onAdd, onDelete, onUse }: {
  keys: VaultKey[]; onAdd: (key: Omit<VaultKey, "id" | "thumbprint">) => Promise<void>; onDelete: (id: string) => void; onUse: (value: string) => void;
}) {
  const [name, setName] = useState("");
  const [type, setType] = useState<VaultKey["type"]>("HMAC secret");
  const [value, setValue] = useState("");
  const [visible, setVisible] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!name.trim() || !value.trim()) { setError("Name and key value are required."); return; }
    if (/-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/.test(value)) {
      setError("Private keys are not accepted. Use only a public key or HMAC secret.");
      return;
    }
    setBusy(true); setError("");
    try { await onAdd({ name: name.trim(), type, value }); setName(""); setValue(""); }
    catch { setError("Key format could not be validated in this browser."); }
    finally { setBusy(false); }
  };
  return <section className="panel-page">
    <PanelHeader eyebrow="LOCAL STORAGE" title="Key vault" description="Keys stay in memory unless you explicitly enable encrypted persistence in Settings. Private keys are rejected." />
    <div className="panel-two-col">
      <form className="card form-card" onSubmit={submit}><div className="panel-title"><div><span className="eyebrow">ADD VERIFICATION KEY</span><h2>Public or shared key</h2></div></div>
        <label>Key name<input value={name} onChange={(event) => setName(event.target.value)} placeholder="Production verification key" /></label>
        <label>Key type<select value={type} onChange={(event) => setType(event.target.value as VaultKey["type"])}><option>HMAC secret</option><option>RSA public</option><option>EC public</option><option>EdDSA public</option></select></label>
        <label>Key material{type === "HMAC secret" ?
          <div className="password-wrap"><input type={visible ? "text" : "password"} value={value} onChange={(event) => {
            if (/-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/.test(event.target.value)) {
              setValue(""); setError("Private keys are not accepted or retained.");
            } else { setValue(event.target.value); setError(""); }
          }} placeholder="Shared secret" autoComplete="new-password" /><button type="button" onClick={() => setVisible(!visible)}>{visible ? "Mask" : "Reveal"}</button></div> :
          <textarea value={value} onChange={(event) => {
            if (/-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/.test(event.target.value)) {
              setValue(""); setError("Private keys are not accepted or retained.");
            } else { setValue(event.target.value); setError(""); }
          }} placeholder="-----BEGIN PUBLIC KEY-----" spellCheck={false} />}</label>
        <div className="notice-banner">Only public keys or explicitly entered HMAC secrets belong here. Private keys are never displayed or stored.</div>
        {error && <p className="inline-error">{error}</p>}<button className="button button-primary" disabled={busy}>{busy ? "Fingerprinting locally…" : "Add key to session vault"}</button>
      </form>
      <div className="card saved-policies"><div className="panel-title"><div><span className="eyebrow">SESSION VAULT</span><h2>Vault entries</h2></div><span className="count-pill">{keys.length}</span></div>
        {!keys.length ? <p className="quiet-text">No keys in this session.</p> : keys.map((key) => <div className="vault-item" key={key.id}><div><strong>{key.name}</strong><small>{key.type} · SHA-256 {key.thumbprint}</small></div><div className="vault-actions"><button onClick={() => onUse(key.value)}>Use</button><button className="danger-link" onClick={() => onDelete(key.id)}>Delete</button></div></div>)}
      </div>
    </div>
  </section>;
}

export function SettingsPanel({ maxBytes, clockSkew, theme, defaultAlgorithms, setDefaultAlgorithms, setMaxBytes, setClockSkew, toggleTheme, evidenceCount, onClose, onClear,
  persistenceEnabled, onEnableEncrypted, onDisableEncrypted, persistenceError, persistenceSaving,
}: {
  maxBytes: number; clockSkew: number; theme: "dark" | "light"; setMaxBytes: (value: number) => void;
  defaultAlgorithms: Algorithm[]; setDefaultAlgorithms: (value: Algorithm[]) => void;
  setClockSkew: (value: number) => void; toggleTheme: () => void; evidenceCount: number; onClose: () => void; onClear: () => void;
  persistenceEnabled: boolean; onEnableEncrypted: (passphrase: string) => void; onDisableEncrypted: () => void; persistenceError: string; persistenceSaving: boolean;
}) {
  const [passphrase, setPassphrase] = useState("");
  const [formError, setFormError] = useState("");
  return <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
    <section className="settings-modal" role="dialog" aria-modal="true" aria-labelledby="settings-title">
      <div className="panel-title"><div><span className="eyebrow">WORKSPACE PREFERENCES</span><h2 id="settings-title">Settings</h2></div><button className="icon-button" onClick={onClose} aria-label="Close settings">×</button></div>
      <label>Maximum token size<input type="number" min="128" max="1048576" step="1024" value={maxBytes} onChange={(event) => setMaxBytes(Math.min(1_048_576, Math.max(128, Number(event.target.value))))} /><small>Bytes · default 16 KB</small></label>
      <label>Default clock skew tolerance<input type="number" min="0" max="3600" value={clockSkew} onChange={(event) => setClockSkew(Math.max(0, Number(event.target.value)))} /><small>Seconds</small></label>
      <fieldset className="settings-algorithms"><legend>Default algorithm allowlist</legend><div className="algorithm-grid">{SUPPORTED_ALGORITHMS.map((algorithm) =>
        <label className="check-option" key={algorithm}><input type="checkbox" checked={defaultAlgorithms.includes(algorithm)}
          onChange={(event) => setDefaultAlgorithms(event.target.checked ? [...defaultAlgorithms, algorithm] : defaultAlgorithms.filter((item) => item !== algorithm))} />{algorithm}</label>)}</div></fieldset>
      <div className="setting-row"><div><strong>Color theme</strong><small>Current: {theme}</small></div><button className="button button-quiet" onClick={toggleTheme}>Switch to {theme === "dark" ? "light" : "dark"}</button></div>
      <div className="retention-settings">
        <strong>Data retention</strong>
        <p>{persistenceEnabled ? persistenceSaving ? "Encrypting and saving the workspace locally…" : "Encrypted local vault enabled. Workspace data is encrypted before browser storage." : "Clear on close is active. No token, key, policy, or evidence is written to browser storage."}</p>
        {!persistenceEnabled ? <form onSubmit={(event) => {
          event.preventDefault();
          if (passphrase.length < 12) { setFormError("Use a passphrase with at least 12 characters."); return; }
          onEnableEncrypted(passphrase); setPassphrase(""); setFormError("");
        }}>
          <label className="sr-only" htmlFor="vault-passphrase">Encryption passphrase</label>
          <input id="vault-passphrase" type="password" autoComplete="new-password" value={passphrase} onChange={(event) => setPassphrase(event.target.value)} placeholder="Choose a passphrase (12+ characters)" />
          <button className="button button-quiet" type="submit">Enable encrypted persistence</button>
        </form> : <button className="button button-quiet" onClick={onDisableEncrypted}>Disable and delete encrypted copy</button>}
        {(formError || persistenceError) && <p className="inline-error" role="alert">{formError || persistenceError}</p>}
        <small>PBKDF2-SHA-256 (310,000 iterations) + AES-256-GCM. The passphrase is never stored. Evidence records: {evidenceCount}.</small>
      </div>
      <div className="setting-actions"><button className="button button-quiet" onClick={onClear}>Clear token & key</button><button className="button button-primary" onClick={onClose}>Done</button></div>
    </section>
  </div>;
}
