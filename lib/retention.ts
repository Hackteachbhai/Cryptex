const STORAGE_KEY = "cryptex.encrypted-workspace.v1";
const ASSOCIATED_DATA = new TextEncoder().encode("CRYPTEX encrypted workspace v1");

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let index = 0; index < bytes.length; index += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(index, index + 0x8000));
  }
  return btoa(binary);
}

function fromBase64(value: string): Uint8Array {
  return Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
}

async function deriveKey(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  const saltBuffer = new ArrayBuffer(salt.byteLength);
  new Uint8Array(saltBuffer).set(salt);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBuffer, iterations: 310_000, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function encryptWorkspace(value: unknown, passphrase: string): Promise<string> {
  if (passphrase.length < 12) throw new Error("Passphrase must contain at least 12 characters.");
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(passphrase, salt);
  const plaintext = new TextEncoder().encode(JSON.stringify(value));
  const ivBuffer = new ArrayBuffer(iv.byteLength);
  new Uint8Array(ivBuffer).set(iv);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv: ivBuffer, additionalData: ASSOCIATED_DATA }, key, plaintext);
  return JSON.stringify({ version: 1, salt: toBase64(salt), iv: toBase64(iv), ciphertext: toBase64(new Uint8Array(ciphertext)) });
}

export async function decryptWorkspace<T>(serialized: string, passphrase: string): Promise<T> {
  const envelope = JSON.parse(serialized) as { version?: number; salt?: string; iv?: string; ciphertext?: string };
  if (envelope.version !== 1 || !envelope.salt || !envelope.iv || !envelope.ciphertext) {
    throw new Error("Encrypted workspace format is invalid.");
  }
  const salt = fromBase64(envelope.salt);
  const iv = fromBase64(envelope.iv);
  const key = await deriveKey(passphrase, salt);
  const ivBuffer = new ArrayBuffer(iv.byteLength);
  new Uint8Array(ivBuffer).set(iv);
  const ciphertext = fromBase64(envelope.ciphertext);
  const ciphertextBuffer = new ArrayBuffer(ciphertext.byteLength);
  new Uint8Array(ciphertextBuffer).set(ciphertext);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: ivBuffer, additionalData: ASSOCIATED_DATA },
    key,
    ciphertextBuffer,
  );
  return JSON.parse(new TextDecoder().decode(plaintext)) as T;
}

export function encryptedWorkspaceExists(): boolean {
  return localStorage.getItem(STORAGE_KEY) !== null;
}

export function readEncryptedWorkspace(): string | null {
  return localStorage.getItem(STORAGE_KEY);
}

export function writeEncryptedWorkspace(serialized: string): void {
  localStorage.setItem(STORAGE_KEY, serialized);
}

export function removeEncryptedWorkspace(): void {
  localStorage.removeItem(STORAGE_KEY);
}
