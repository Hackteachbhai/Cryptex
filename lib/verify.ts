import { compactVerify, importSPKI } from "jose";
import { decodeJwt } from "./decode";
import type { VaultKey } from "./types";
import type { Algorithm } from "./types";

export class VerificationRefusal extends Error {
  constructor(message: string, public readonly code: string) {
    super(message);
    this.name = "VerificationRefusal";
  }
}

const DIGESTS: Record<Exclude<Algorithm, "EdDSA">, string> = {
  HS256: "SHA-256", HS384: "SHA-384", HS512: "SHA-512",
  RS256: "SHA-256", RS384: "SHA-384", RS512: "SHA-512",
  ES256: "SHA-256", ES384: "SHA-384", ES512: "SHA-512",
};

function decodeSignature(segment: string): Uint8Array {
  const binary = atob(segment.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - segment.length % 4) % 4));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function constantTimeEqual(left: Uint8Array, right: Uint8Array): boolean {
  let difference = left.length ^ right.length;
  const length = Math.max(left.length, right.length);
  for (let index = 0; index < length; index += 1) {
    difference |= (left[index % (left.length || 1)] ?? 0) ^ (right[index % (right.length || 1)] ?? 0);
  }
  return difference === 0;
}

function keyKind(algorithm: Algorithm): "hmac" | "public" {
  return algorithm.startsWith("HS") ? "hmac" : "public";
}

export async function validateVaultKey(type: VaultKey["type"], value: string): Promise<void> {
  if (type === "HMAC secret") {
    if (!value) throw new VerificationRefusal("Key material is empty.", "key-format");
    return;
  }
  if (/-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/.test(value)) {
    throw new VerificationRefusal("Private keys are not accepted.", "private-key");
  }
  if (!value.includes("-----BEGIN PUBLIC KEY-----")) {
    throw new VerificationRefusal("A public key in PEM SubjectPublicKeyInfo format is required.", "key-format");
  }
  try {
    if (type === "EdDSA public") {
      await importSPKI(value, "EdDSA");
      return;
    }
    const pem = value.replace(/-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----|\s/g, "");
    const bytes = Uint8Array.from(atob(pem), (char) => char.charCodeAt(0));
    if (type === "RSA public") {
      await crypto.subtle.importKey("spki", bytes, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
      return;
    }
    for (const namedCurve of ["P-256", "P-384", "P-521"] as const) {
      try {
        await crypto.subtle.importKey("spki", bytes, { name: "ECDSA", namedCurve }, false, ["verify"]);
        return;
      } catch {
        continue;
      }
    }
    throw new Error("key-format");
  } catch {
    throw new VerificationRefusal("Public key format is invalid or does not match the selected type.", "key-format");
  }
}

export async function verifyJwtSignature(
  token: string,
  algorithm: Algorithm,
  keyValue: string,
  selectedAlgorithms: Algorithm[],
  maxBytes = 16_384,
): Promise<boolean> {
  if (!selectedAlgorithms.includes(algorithm)) {
    throw new VerificationRefusal("Algorithm is not allowed by the selected policy.", "algorithm-not-allowed");
  }
  const parts = token.split(".");
  if (parts.length !== 3) throw new VerificationRefusal("Token format is invalid.", "format");
  const decoded = await decodeJwt(token, maxBytes);
  if (decoded.header.alg !== algorithm) {
    throw new VerificationRefusal("Selected algorithm does not match the token header.", "algorithm-mismatch");
  }
  if (keyKind(algorithm) === "hmac" && keyValue.includes("-----BEGIN")) {
    throw new VerificationRefusal("Algorithm/key mismatch: this HMAC algorithm requires a shared secret, not a PEM public key.", "key-mismatch");
  }
  if (keyKind(algorithm) === "public" && !keyValue.includes("-----BEGIN PUBLIC KEY-----")) {
    throw new VerificationRefusal("Algorithm/key mismatch: this algorithm requires a PEM SubjectPublicKeyInfo public key.", "key-mismatch");
  }
  if (algorithm === "EdDSA") {
    try {
      const publicKey = await importSPKI(keyValue, "EdDSA");
      await compactVerify(token, publicKey, { algorithms: ["EdDSA"] });
      return true;
    } catch (error) {
      if (error instanceof VerificationRefusal) throw error;
      throw new Error("signature-failed");
    }
  }

  const [encodedHeader, encodedPayload, encodedSignature] = parts;
  const signingInput = new TextEncoder().encode(`${encodedHeader}.${encodedPayload}`);
  const signature = decodeSignature(encodedSignature);
  const digest = DIGESTS[algorithm];

  try {
    if (algorithm.startsWith("HS")) {
      const cryptoKey = await crypto.subtle.importKey(
        "raw", new TextEncoder().encode(keyValue), { name: "HMAC", hash: digest }, false, ["sign"],
      );
      const expected = new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, signingInput));
      return constantTimeEqual(expected, signature);
    }

    const pem = keyValue.replace(/-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----|\s/g, "");
    const publicBytes = Uint8Array.from(atob(pem), (char) => char.charCodeAt(0));
    const isRsa = algorithm.startsWith("RS");
    const importAlgorithm: AlgorithmIdentifier | RsaHashedImportParams | EcKeyImportParams = isRsa
      ? { name: "RSASSA-PKCS1-v1_5", hash: digest }
      : { name: "ECDSA", namedCurve: algorithm === "ES256" ? "P-256" : algorithm === "ES384" ? "P-384" : "P-521" };
    const cryptoKey = await crypto.subtle.importKey("spki", publicBytes, importAlgorithm, false, ["verify"]);
    const verifyAlgorithm: AlgorithmIdentifier | RsaPssParams | EcdsaParams = isRsa
      ? { name: "RSASSA-PKCS1-v1_5" }
      : { name: "ECDSA", hash: digest };
    const signatureBuffer = new ArrayBuffer(signature.byteLength);
    new Uint8Array(signatureBuffer).set(signature);
    return await crypto.subtle.verify(verifyAlgorithm, cryptoKey, signatureBuffer, signingInput);
  } catch {
    throw new Error("signature-failed");
  }
}
