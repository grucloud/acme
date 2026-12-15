# @grucloud/acme

A minimal, security-hardened **RFC 8555 (ACME v2)** client for **Node.js 26+**, implemented with [Rubico](https://rubico.land/) pipelines, zero external dependencies other than `rubico`, and zero `class` declarations.

## Features

- **Full RFC 8555 lifecycle:** directory discovery, account creation/lookup, order creation, `http-01` & `dns-01` challenge helpers, authorization & order polling (`Retry-After` seconds and HTTP-date), PKCS#10 CSR generation (pure Node `node:crypto` + ASN.1 DER), order finalization, PEM chain download, and certificate revocation (account `kid` or certificate `jwk` key).
- **Crypto support:** ECDSA (`P-384` / `ES384`, `P-521` / `ES512`) and RSA (`>= 3072`-bit / `RS256`) for both JWS requests and PKCS#10 CSRs (phased-out `P-256` and RSA `< 3072` are rejected).
- **Security hardening:**
  - Enforces `https:` (except loopback `127.0.0.1` / `localhost` / `::1` or explicit `allowInsecureHttp: true`), pins all server-returned URLs (`directory`, `Location`, `authorizations`, `challenges`, `finalize`, `certificate`, `kid`) to the directory origin, rejects embedded URL credentials, and sets `redirect: "error"`.
  - Streams response bodies with a configurable `maxResponseBytes` cap (cancelling the stream immediately on overflow) and per-request `AbortSignal.timeout(timeoutMs)`.
  - Validates RFC 8555 challenge `token` and `Replay-Nonce` headers as base64url, caps and rotates the LIFO nonce pool, and flushes stale nonces on `badNonce`.
  - Normalizes and deduplicates domains to Punycode A-labels (RFC 8555 §7.1.4), rejects IP literals / single-label domains / invalid wildcards, and omits Subject `CN` when > 64 bytes (RFC 5280).
- **100% test coverage:** 100% lines, 100% branches, and 100% functions across `client.js`, `crypto.js`, `http.js`, and `index.js`.

## Requirements

- Node.js `>= 26`
- ESM (`"type": "module"`)

## Install

```bash
pnpm add @grucloud/acme
```

## Quick Start

### Issue a Certificate (`http-01`)

```js
import { writeFileSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import {
  createAcmeClient,
  generateAccountKey,
  generateDomainKey,
  LETS_ENCRYPT_STAGING,
} from "@grucloud/acme";

const webroot = "/var/www/html/.well-known/acme-challenge";
const client = await createAcmeClient({ directoryUrl: LETS_ENCRYPT_STAGING });

const accountKey = generateAccountKey();
const { url: accountUrl } = await client.createAccount({
  accountKey,
  contact: ["mailto:ops@example.com"],
  termsOfServiceAgreed: true,
});

const domainKey = generateDomainKey({ type: "ec", namedCurve: "P-384" });
const { certificate } = await client.obtainCertificate({
  accountKey,
  accountUrl,
  domains: ["example.com", "www.example.com"],
  domainKey,
  challengeType: "http-01",
  onChallenge: ({ token, keyAuthorization }) => {
    writeFileSync(join(webroot, token), keyAuthorization, "utf8");
  },
  onChallengeCleanup: ({ token }) => {
    unlinkSync(join(webroot, token));
  },
});

writeFileSync("fullchain.pem", certificate, "utf8");
writeFileSync(
  "privkey.pem",
  domainKey.privateKey.export({ type: "pkcs8", format: "pem" }),
  { mode: 0o600 },
);
```

### Issue a Wildcard Certificate (`dns-01`)

```js
const { certificate } = await client.obtainCertificate({
  accountKey,
  accountUrl,
  domains: ["example.com", "*.example.com"],
  challengeType: "dns-01",
  onChallenge: async ({ domain, dns01 }) => {
    // Create TXT record at _acme-challenge.<domain> with value `dns01`
    await dnsProvider.upsertTxt(`_acme-challenge.${domain}`, dns01);
  },
  onChallengeCleanup: async ({ domain, dns01 }) => {
    await dnsProvider.deleteTxt(`_acme-challenge.${domain}`, dns01);
  },
});
```

### Revoke a Certificate

Revoke using either the account key (`accountUrl` + `accountKey`) or the certificate's own private key (omit `accountUrl` per RFC 8555 §7.6):

```js
// Using the account key (kid)
await client.revokeCertificate({
  accountKey,
  accountUrl,
  certificatePem: certificate,
  reason: 4, // superseded (RFC 5280 CRLReason: 0..6, 8..10)
});

// Or using the certificate's domain key (jwk)
await client.revokeCertificate({
  accountKey: domainKey,
  certificatePem: certificate,
  reason: 1, // keyCompromise
});
```

## Examples

Runnable scripts are in [`examples/`](./examples/):

- [`examples/http01.js`](./examples/http01.js) — Webroot HTTP-01 issuance (for Nginx, Apache, or any static file server).
- [`examples/dns01.js`](./examples/dns01.js) — DNS-01 issuance (including wildcard domains) with a pluggable TXT record hook.
- [`examples/httpsServer.js`](./examples/httpsServer.js) — Zero-downtime Node.js `http` + `https` server serving `/.well-known/acme-challenge/` on port 80 and hot-reloading TLS certificates via `server.setSecureContext(...)`.

Run an example against Let's Encrypt staging:

```bash
ACME_DOMAINS=example.com,www.example.com \
ACME_EMAIL=ops@example.com \
ACME_WEBROOT=/var/www/html \
ACME_OUT_DIR=./certs \
node examples/http01.js
```

## Integration

### 1. Embedded Node.js HTTPS Server (Zero Downtime)

See [`examples/httpsServer.js`](./examples/httpsServer.js) for a complete pattern:

1. Start an HTTP listener on port `80` that serves tokens from an in-memory `Map` at `/.well-known/acme-challenge/<token>` and redirects all other traffic to `https://`.
2. Call `client.obtainCertificate({ ..., onChallenge: ({ token, keyAuthorization }) => challenges.set(token, keyAuthorization), onChallengeCleanup: ({ token }) => challenges.delete(token) })`.
3. Start the `https.createServer({ key, cert })` listener on port `443`.
4. On renewal (e.g. every 60 days), call `obtainCertificate` again and swap certificates live with `httpsServer.setSecureContext({ key, cert })`.

### 2. Nginx / Reverse Proxy Webroot

Serve `/.well-known/acme-challenge/` from a dedicated webroot directory:

```nginx
server {
  listen 80;
  server_name example.com www.example.com;

  location ^~ /.well-known/acme-challenge/ {
    root /var/www/acme;
    default_type "text/plain";
  }

  location / {
    return 301 https://$host$request_uri;
  }
}
```

Then run [`examples/http01.js`](./examples/http01.js) with `ACME_WEBROOT=/var/www/acme` and reload Nginx (`nginx -s reload`) after writing `fullchain.pem` and `privkey.pem`.

### 3. Local Integration Testing with Let's Encrypt Pebble

You can run the full end-to-end integration test (`test/integration.test.js`) against [Pebble](https://github.com/letsencrypt/pebble), Let's Encrypt's official ACME v2 test server:

```bash
# 1. Start Pebble (with HTTP-01 pointing at your host port 5002)
docker run --rm -p 14000:14000 -e PEBBLE_VA_NOSLEEP=1 \
  ghcr.io/letsencrypt/pebble:latest \
  -config /test/config/pebble-config.json -strict

# 2. Run the integration test against Pebble
NODE_TLS_REJECT_UNAUTHORIZED=0 \
ACME_INTEGRATION_DIRECTORY_URL=https://127.0.0.1:14000/dir \
ACME_INTEGRATION_DOMAIN=localhost.localdomain \
ACME_INTEGRATION_HTTP_PORT=5002 \
npm run test:integration
```

`test/integration.test.js` is automatically skipped during `npm test` unless `ACME_INTEGRATION_DIRECTORY_URL` is set.

## API Reference

### `createAcmeClient(options)`

Fetches the ACME directory upfront (unless `directory` is supplied) and returns a Promise resolving to the client object.

| Option | Default | Description |
| --- | --- | --- |
| `directoryUrl` | `LETS_ENCRYPT_STAGING` | ACME directory URL (`LETS_ENCRYPT_PRODUCTION` for production). |
| `directory` | `undefined` | Pre-fetched directory document (skips `GET /directory`). |
| `fetch` | `globalThis.fetch` | Custom `fetch` implementation. |
| `pollIntervalMs` | `1000` | Default delay between status polls when `Retry-After` is absent. |
| `maxPollAttempts` | `30` | Maximum poll attempts before timing out. |
| `timeoutMs` | `30000` | Per-request timeout via `AbortSignal.timeout`. |
| `maxRetryDelayMs` | `60000` | Upper bound applied to `Retry-After` delays. |
| `maxResponseBytes` | `1048576` | Maximum response body size (1 MiB) before cancelling stream. |
| `allowInsecureHttp` | `false` | Permit non-loopback `http://` ACME URLs (testing only). |

### Client Methods

- `client.directory` / `client.getDirectory()` — Resolved ACME directory document.
- `client.createAccount({ accountKey, contact, termsOfServiceAgreed, onlyReturnExisting })` — Returns `{ url, account }`.
- `client.createOrder({ accountKey, accountUrl, domains, notBefore, notAfter })` — Returns `{ url, order }`.
- `client.getOrder({ accountKey, accountUrl, orderUrl })` — Fetches an order via POST-as-GET.
- `client.getAuthorization({ accountKey, accountUrl, authzUrl })` — Fetches and enriches an authorization (`keyAuthorization`, `dns01` on each challenge).
- `client.getAuthorizations({ accountKey, accountUrl, order })` — Fetches all authorizations for an order.
- `client.triggerChallenge({ accountKey, accountUrl, challengeUrl })` — Signals the CA to validate a challenge.
- `client.pollAuthorization({ accountKey, accountUrl, authzUrl })` — Polls until `"valid"` or terminal failure.
- `client.finalizeOrder({ accountKey, accountUrl, finalizeUrl, csr })` — Submits base64url DER CSR.
- `client.pollOrder({ accountKey, accountUrl, orderUrl })` — Polls until `"valid"` or `"invalid"`.
- `client.downloadCertificate({ accountKey, accountUrl, certificateUrl })` — Downloads and validates PEM certificate chain.
- `client.revokeCertificate({ accountKey, accountUrl, certificatePem, reason })` — Revokes a certificate (`kid` or `jwk`).
- `client.obtainCertificate({ accountKey, accountUrl, domains, domainKey, challengeType, onChallenge, onChallengeCleanup })` — Full end-to-end issuance returning `{ certificate, domainKey, order, csr }`.

### Crypto & Low-Level Exports

- `generateAccountKey()` — Generates an EC P-384 key pair.
- `generateDomainKey({ type, namedCurve, modulusLength })` — Generates EC (`P-384`, `P-521`) or RSA (`>= 3072`) key pair.
- `createCsr({ domains, domainKey })` — Returns `Promise<{ der, base64url, pem }>`.
- `signJws({ payload, url, nonce, accountKey, accountUrl })` — Builds a flattened RFC 8555 JWS object.
- `publicJwkOf(key)`, `jwkThumbprint(key)`, `keyAuthorization({ token, accountKey })`, `dns01Value({ token, accountKey })`, `pemToLeafDerBase64Url(pem)`, `toBase64Url(input)`.
- `fetchDirectory({ directoryUrl, fetch, timeoutMs, maxResponseBytes, allowInsecureHttp })`.
- `LETS_ENCRYPT_STAGING`, `LETS_ENCRYPT_PRODUCTION`.

## Testing & Coverage

```bash
# Unit & mock-ACME test suite
npm test

# Full coverage report + HTML report at coverage/index.html
npm run test:coverage
```
