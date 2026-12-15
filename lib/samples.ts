function b64(value: string) {
  return btoa(value).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

export const SAMPLE_TOKENS = [
  { label: "valid HS256 (demo)" },
  { label: "expired" },
  { label: "alg:none" },
  { label: "weak secret (HS256)" },
  { label: "RS256 (key required)" },
];

const encode = (value: string) => b64(value);
const toPem = (bytes: ArrayBuffer) => {
  const raw = String.fromCharCode(...new Uint8Array(bytes));
  const base64 = btoa(raw).match(/.{1,64}/g)?.join("\n") ?? "";
  return `-----BEGIN PUBLIC KEY-----\n${base64}\n-----END PUBLIC KEY-----`;
};

export async function createSample(label: string): Promise<{ token: string; key?: string }> {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: label.includes("RS256") ? "RS256" : label.includes("alg:none") ? "none" : "HS256", typ: "JWT" };
  const payload = {
    sub: "demo-user",
    iat: label === "expired" ? now - 7200 : now - 5,
    exp: label === "expired" ? now - 3600 : now + 900,
    iss: "cryptex-demo",
    aud: "cryptex-app",
  };
  const input = `${encode(JSON.stringify(header))}.${encode(JSON.stringify(payload))}`;
  if (header.alg === "none") return { token: `${input}.` };

  if (header.alg === "RS256") {
    const pair = await crypto.subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      true,
      ["sign", "verify"],
    );
    const publicPem = toPem(await crypto.subtle.exportKey("spki", pair.publicKey));
    const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", pair.privateKey, new TextEncoder().encode(input));
    return { token: `${input}.${encode(String.fromCharCode(...new Uint8Array(signature)))}`, key: publicPem };
  }

  const key = label.includes("weak secret")
    ? "weak"
    : b64(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));
  const keyObject = await crypto.subtle.importKey("raw", new TextEncoder().encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signature = await crypto.subtle.sign("HMAC", keyObject, new TextEncoder().encode(input));
  return { token: `${input}.${encode(String.fromCharCode(...new Uint8Array(signature)))}`, key };
}
