import { describe, expect, it } from "vitest";
import { decodeJwt } from "../lib/decode";
import { calculateFindings, calculateRiskScore } from "../lib/findings";
import { createEvidence, isEvidenceEnvelope } from "../lib/evidence";
import { verifyJwtSignature, VerificationRefusal } from "../lib/verify";
import { decryptWorkspace, encryptWorkspace } from "../lib/retention";
import type { DecodedToken } from "../lib/types";

const encode = (value: string) => btoa(value).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
const token = (header: object, payload: object, signature = "c2ln") =>
  `${encode(JSON.stringify(header))}.${encode(JSON.stringify(payload))}.${signature}`;

describe("JWT decoding and evidence", () => {
  it("decodes the header and payload without verifying the signature", async () => {
    const result = await decodeJwt(token({ alg: "HS256" }, { sub: "alice" }));
    expect(result.header.alg).toBe("HS256");
    expect(result.payload.sub).toBe("alice");
    expect(result.signature.length).toBeGreaterThan(0);
  });

  it("rejects duplicate JSON member names before parsing claims", async () => {
    const encodedHeader = encode('{"alg":"HS256","alg":"none"}');
    await expect(decodeJwt(`${encodedHeader}.${encode("{}")}.`)).rejects.toThrow("Duplicate key detected: alg");
  });

  it("reports JSON parsing errors against the affected JWT part", async () => {
    await expect(decodeJwt(`${encode("{}")}.${encode("not json")}.`)).rejects.toThrow("Invalid JSON in payload");
  });

  it("rejects input larger than configured size with a typed error", async () => {
    await expect(decodeJwt("x".repeat(12), 10)).rejects.toMatchObject({ code: "size-limit" });
  });

  it("emits the alg:none finding", async () => {
    const decoded = await decodeJwt(token({ alg: "none" }, {}));
    expect(calculateFindings(decoded, null).map((item) => item.id)).toContain("JWT-ALG-001");
  });

  it("refuses an RSA header when given an HMAC secret", async () => {
    await expect(verifyJwtSignature(token({ alg: "RS256" }, {}), "RS256", "hmac secret", ["RS256"]))
      .rejects.toBeInstanceOf(VerificationRefusal);
    await expect(verifyJwtSignature(token({ alg: "RS256" }, {}), "RS256", "hmac secret", ["RS256"]))
      .rejects.toMatchObject({ code: "key-mismatch" });
  });

  it("verifies a real HS256 signature with the supplied secret", async () => {
    const secret = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));
    const input = `${encode(JSON.stringify({ alg: "HS256" }))}.${encode(JSON.stringify({ sub: "alice" }))}`;
    const cryptoKey = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const signature = await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(input));
    const signatureSegment = btoa(String.fromCharCode(...new Uint8Array(signature))).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
    expect(await verifyJwtSignature(`${input}.${signatureSegment}`, "HS256", secret, ["HS256"])).toBe(true);
  });

  it("computes a transparent weighted risk score", async () => {
    const decoded = await decodeJwt(token({ alg: "none" }, {}));
    const result = calculateRiskScore(calculateFindings(decoded, null));
    expect(result.deductions).toBe(60);
    expect(result.score).toBe(40);
  });

  it("validates the evidence envelope schema", async () => {
    const decoded = await decodeJwt(token({ alg: "HS256" }, { sub: "alice" }));
    const envelope = createEvidence(decoded, null, "not_verified", [{ id: "JWT-DECODE-001", outcome: "advisory" }]);
    expect(isEvidenceEnvelope(envelope)).toBe(true);
    expect(isEvidenceEnvelope({ ...envelope, input: { ...envelope.input, retained: true } })).toBe(false);
  });

  it("encrypts retained workspace data and requires the passphrase to decrypt", async () => {
    const encrypted = await encryptWorkspace({ token: "never plaintext in storage" }, "correct horse battery staple");
    expect(encrypted).not.toContain("never plaintext in storage");
    await expect(decryptWorkspace(encrypted, "wrong passphrase")).rejects.toThrow();
    await expect(decryptWorkspace<{ token: string }>(encrypted, "correct horse battery staple"))
      .resolves.toEqual({ token: "never plaintext in storage" });
  });
});
