# CRYPTEX JWT Inspector

Local-first JWT inspection and evidence workspace built with the Next.js App Router, TypeScript, Tailwind CSS, Zustand, Web Crypto, and `jose`.

## Run locally

```sh
npm install
npm run dev
```

Open `http://localhost:3000/jwt`. Run `npm run typecheck`, `npm test`, and `npm run build` for validation.

## Security behavior

- Token decoding, hashing, signature verification, evidence generation, and key fingerprinting run in the browser. The app does not fetch JWKS or send analysis inputs to a server.
- Decoding is not verification. Verification requires a selected policy, an allowed algorithm, a key, a successful signature check, and passing configured claim checks.
- Tokens, keys, policies, and evidence are held in memory by default. Optional encrypted persistence uses PBKDF2-SHA-256 and AES-256-GCM; its passphrase is never stored.
- Heuristic findings and the weighted risk score are advisory only, not a formal security assessment.
- Only public keys and HMAC secrets are accepted by the key vault. Do not paste private keys or production secrets into a demo workspace.
