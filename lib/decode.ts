import type { DecodedToken } from "./types";

export class JwtDecodeError extends Error {
  constructor(message: string, public readonly code: string) {
    super(message);
    this.name = "JwtDecodeError";
  }
}

function decodeBase64Url(segment: string, label: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(segment)) {
    const position = [...segment].findIndex((character) => !/[A-Za-z0-9_-]/.test(character));
    throw new JwtDecodeError(`Invalid Base64URL in ${label} at position ${position}`, "base64url");
  }
  const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  try {
    const binary = atob(padded);
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  } catch {
    throw new JwtDecodeError(`Invalid Base64URL in ${label} at position 0`, "base64url");
  }
}

function parseJsonNoDuplicates(text: string, label: string): unknown {
  let index = 0;
  const whitespace = () => {
    while (/\s/.test(text[index] ?? "") && index < text.length) index += 1;
  };
  const fail = (): never => {
    throw new JwtDecodeError(`Invalid JSON in ${label}`, "json");
  };
  const parseString = (): string => {
    const start = index;
    if (text[index] !== '"') return fail();
    index += 1;
    while (index < text.length) {
      if (text[index] === "\\") {
        index += 2;
        continue;
      }
      if (text[index] === '"') {
        index += 1;
        try {
          return JSON.parse(text.slice(start, index)) as string;
        } catch {
          return fail();
        }
      }
      if (text.charCodeAt(index) < 0x20) return fail();
      index += 1;
    }
    return fail();
  };
  const parseValue = (): unknown => {
    whitespace();
    const character = text[index];
    if (character === "{") {
      index += 1;
      whitespace();
      const object: Record<string, unknown> = {};
      const keys = new Set<string>();
      if (text[index] === "}") { index += 1; return object; }
      while (index < text.length) {
        whitespace();
        const key = parseString();
        if (keys.has(key)) throw new JwtDecodeError(`Duplicate key detected: ${key}`, "duplicate-key");
        keys.add(key);
        whitespace();
        if (text[index] !== ":") return fail();
        index += 1;
        object[key] = parseValue();
        whitespace();
        if (text[index] === "}") { index += 1; return object; }
        if (text[index] !== ",") return fail();
        index += 1;
      }
      return fail();
    }
    if (character === "[") {
      index += 1;
      whitespace();
      const values: unknown[] = [];
      if (text[index] === "]") { index += 1; return values; }
      while (index < text.length) {
        values.push(parseValue());
        whitespace();
        if (text[index] === "]") { index += 1; return values; }
        if (text[index] !== ",") return fail();
        index += 1;
      }
      return fail();
    }
    if (character === '"') return parseString();
    const rest = text.slice(index);
    const literal = /^(?:true|false|null)/.exec(rest)?.[0];
    if (literal) {
      index += literal.length;
      return literal === "true" ? true : literal === "false" ? false : null;
    }
    const number = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(rest)?.[0];
    if (number) {
      index += number.length;
      return Number(number);
    }
    return fail();
  };
  const result = parseValue();
  whitespace();
  if (index !== text.length) return fail();
  return result;
}

function parsePart(segment: string, label: string): Record<string, unknown> {
  const bytes = decodeBase64Url(segment, label);
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new JwtDecodeError(`Invalid UTF-8 in ${label}`, "utf8");
  }
  const parsed = parseJsonNoDuplicates(text, label);
  if (parsed === null || Array.isArray(parsed) || typeof parsed !== "object") {
    throw new JwtDecodeError(`${label === "header" ? "Header" : "Payload"} must be a JSON object`, "shape");
  }
  return parsed as Record<string, unknown>;
}

export async function decodeJwt(token: string, maxBytes = 16_384): Promise<DecodedToken> {
  const byteLength = new TextEncoder().encode(token).byteLength;
  if (byteLength > maxBytes) {
    throw new JwtDecodeError(`Token exceeds configured size limit (${maxBytes} bytes)`, "size-limit");
  }
  const segments = token.split(".");
  if (segments.length !== 3) {
    throw new JwtDecodeError(`Invalid: expected 3 segments, got ${segments.length}`, "segments");
  }
  const [headerSegment, payloadSegment, signatureSegment] = segments;
  const header = parsePart(headerSegment, "header");
  const payload = parsePart(payloadSegment, "payload");
  const signature = decodeBase64Url(signatureSegment, "signature");
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  const inputHash = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  return { header, payload, signature, headerSegment, payloadSegment, signatureSegment, inputHash, byteLength };
}

export function utf8ByteLength(value: string): number {
  return new TextEncoder().encode(value).byteLength;
}

export function bytesToHex(bytes: Uint8Array): string {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}
