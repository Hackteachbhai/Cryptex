export const SUPPORTED_ALGORITHMS = [
  "HS256", "HS384", "HS512", "RS256", "RS384", "RS512",
  "ES256", "ES384", "ES512", "EdDSA",
] as const;

export type Algorithm = (typeof SUPPORTED_ALGORITHMS)[number];
export type EvidenceState = "verified" | "not_verified" | "failed" | "advisory";
export type Severity = "Critical" | "High" | "Medium" | "Low";

export interface Policy {
  id: string;
  algorithms: Algorithm[];
  issuer: string;
  audience: string;
  clockSkew: number;
  maxLifetime: number;
  revision: number;
}

export interface DecodedToken {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signature: Uint8Array;
  headerSegment: string;
  payloadSegment: string;
  signatureSegment: string;
  inputHash: string;
  byteLength: number;
}

export interface Finding {
  id: string;
  severity: Severity;
  weight: number;
  evidence: string;
  explanation: string;
  impact: string;
  remediation: string;
  inputHash: string;
  policyId: string;
  outcome: EvidenceState;
}

export interface EvidenceEnvelope {
  schema: "cryptex.evidence/v1";
  analysis_id: string;
  created_at: string;
  engine: { name: "cryptex-jwt"; version: "1.0" };
  input: { sha256: string; bytes: number; retained: false };
  policy: { id: string; revision: string };
  verification: {
    state: EvidenceState;
    checks: Array<{ id: string; outcome: EvidenceState; evidence?: string }>;
  };
  limitations: string[];
}

export interface VaultKey {
  id: string;
  name: string;
  type: "HMAC secret" | "RSA public" | "EC public" | "EdDSA public";
  value: string;
  thumbprint: string;
}
