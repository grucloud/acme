# @grucloud/acme

A minimal, security-hardened **RFC 8555 (ACME v2)** client for **Node.js 26+**.

**Purpose:** Let your Node.js application issue and renew its own HTTPS certificates directly (via Let's Encrypt or any ACME v2 CA) so you don't have to deploy, configure, and maintain a reverse proxy (Nginx, Caddy) or external renewal daemon (Certbot) just to manage TLS certificates.

## Features

- **In-process HTTPS certificate management:** Serve `http-01` challenges from memory on port 80 and hot-reload TLS certificates on a running `node:https` server via `server.setSecureContext(...)` with zero downtime.
- **Full RFC 8555 lifecycle:** directory discovery, account creation/lookup, order creation, `http-01` & `dns-01` challenges, authorization & order polling (`Retry-After` seconds and HTTP-date), pure-Node PKCS#10 CSR generation (`node:crypto` + ASN.1 DER), order finalization, PEM chain download, and certificate revocation (account `kid` or certificate `jwk` key).
- **Modern cryptography:** ECDSA (`P-384` / `ES384`, `P-521` / `ES512`) and RSA (`>= 3072`-bit / `RS256`) for both JWS requests and PKCS#10 CSRs (phased-out `P-256` and RSA `< 3072` are rejected).
- **Minimal footprint:** Only one runtime dependency (`riocuru`).
- **Security hardening:**
  - Enforces `https:` (except loopback `127.0.0.1` / `localhost` / `::1` or explicit `allowInsecureHttp: true`), pins all server-returned URLs (`directory`, `Location`, `authorizations`, `challenges`, `finalize`, `certificate`, `kid`) to the directory origin, rejects embedded URL credentials, and sets `redirect: "error"`.
  - Streams response bodies with a configurable `maxResponseBytes` cap (cancelling the stream immediately on overflow) and per-request `AbortSignal.timeout(timeoutMs)`.
  - Validates RFC 8555 challenge `token` and `Replay-Nonce` headers as base64url, caps and rotates the LIFO nonce pool, and flushes stale nonces on `badNonce`.
  - Normalizes and deduplicates domains to Punycode A-labels (RFC 8555 §7.1.4), rejects IP literals / single-label domains / invalid wildcards, and omits Subject `CN` when > 64 bytes (RFC 5280).
- **100% test coverage:** 100% lines, 100% branches, and 100% functions across `client.js`, `crypto.js`, `http.js`, `manager.js`, `store.js`, `acmeServer.js`, and `index.js`.

## Requirements

- Node.js `>= 26`
- ESM (`"type": "module"`)

## Install

```bash
pnpm add @grucloud/acme
```

## Quick Start

### Serve HTTPS Directly from Node.js (No Nginx or Caddy)

Use `manageCertificate` to handle `http-01` challenge serving, key/account/certificate persistence, and automatic periodic renewal, then plug `{ key, cert }` straight into `node:https`:

```js
import { createServer as createHttpsServer } from "node:https";
import { LETS_ENCRYPT_PRODUCTION, manageCertificate } from "@grucloud/acme";

export async function startServer({
  domains,
  contact,
  stateDir,
  directoryUrl = LETS_ENCRYPT_PRODUCTION,
  httpPort = 80,
  httpsPort = 443,
}) {
  const { key, cert, startRenewal } = await manageCertificate({
    domains,
    contact,
    stateDir,
    directoryUrl,
    httpPort,
  });

  const httpsServer = createHttpsServer({ key, cert }, (_req, res) => {
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("Hello over direct Node.js HTTPS!\n");
  }).listen(httpsPort);

  startRenewal(({ key: nextKey, cert: nextCert }) =>
    httpsServer.setSecureContext({ key: nextKey, cert: nextCert }),
  );

  return httpsServer;
}

await startServer({
  domains: process.env.ACME_DOMAINS.split(","),
  contact: process.env.ACME_CONTACT.split(","),
  stateDir: process.env.ACME_STATE_DIR,
  directoryUrl: process.env.ACME_DIRECTORY_URL,
});
```

> Persist `accountKey`, `accountUrl`, `domainKey`, and `certificate` in a persistent state directory (`ACME_STATE_DIR` or systemd's `$STATE_DIRECTORY/acme`) so restarts reuse the existing certificate and don't hit Let's Encrypt rate limits. See [`examples/httpsServer.js`](./examples/httpsServer.js) for a complete implementation with atomic writes, `0o600` private key permissions, and daily `X509Certificate` expiry checks.

### State Directory Layout

```text
$ACME_STATE_DIR/        # chmod 700, owned by the Node.js service user (e.g. /var/lib/<app>/acme)
├── account.key.pem     # chmod 600 — PKCS#8 account private key
├── account.json        # chmod 600 — { "url": "https://..." }
├── privkey.pem         # chmod 600 — PKCS#8 domain private key
└── fullchain.pem       # chmod 644 — PEM certificate chain
```

- **Linux / systemd:** Use `StateDirectory=<app>` in your unit file (`examples/httpsServer.js` automatically falls back to `$STATE_DIRECTORY/acme`).
- **Node / CI containers:** Mount a persistent volume at `$ACME_STATE_DIR`.
- **Avoid:** `/tmp`, ephemeral container layers, or committing keys to git.

### Wildcard Certificates (`dns-01`)

```js
const domains = process.env.ACME_DOMAINS.split(","); // e.g. "yourdomain.tld,*.yourdomain.tld"

const { certificate } = await client.obtainCertificate({
  accountKey,
  accountUrl,
  domains,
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

- [`examples/httpsServer.js`](./examples/httpsServer.js) — Direct Node.js `http` + `https` server with `ACME_STATE_DIR` persistence (load-or-create keys/account, atomic writes, daily `X509Certificate` expiry check) and hot `setSecureContext` renewal (no reverse proxy needed).
- [`examples/dns01.js`](./examples/dns01.js) — DNS-01 issuance (including wildcard domains) with a pluggable TXT record hook.
- [`examples/http01.js`](./examples/http01.js) — Standalone `http-01` issuance writing challenge files to a directory and saving `fullchain.pem` / `privkey.pem`.

Run an example using Node's built-in `--env-file` flag (see [`.env.example`](./.env.example)):

```bash
cp .env.example .env
# Fill in ACME_DOMAINS, ACME_CONTACT, and ACME_STATE_DIR in .env
node --env-file=.env examples/httpsServer.js
```

## Local Testing Without Docker

Use `createAcmeServer` (imported from `@grucloud/acme` or `@grucloud/acme/acmeServer`) to run full end-to-end HTTP-01 tests (including JWS verification, real HTTP-01 callbacks, X.509 v3 certificate issuance signed by an ephemeral test CA, renewal, and revocation) entirely in Node.js with zero external binaries or containers:

```js
import { createAcmeClient, createAcmeServer, startChallengeHttpServer } from "@grucloud/acme";

const challenges = new Map();
const challengeServer = await startChallengeHttpServer({ port: 0 })(challenges);
const acmeServer = await createAcmeServer({
  httpPort: challengeServer.address().port,
});

const client = await createAcmeClient({
  directoryUrl: acmeServer.directoryUrl,
  pollIntervalMs: 10,
});
```

Run the built-in end-to-end integration tests with:

```bash
npm run test:integration
```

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

### Certificate Manager (`manageCertificate`)

- `manageCertificate({ domains, contact, stateDir, directoryUrl, httpPort, challengeType, renewBeforeDays, checkIntervalMs, onChallenge, onChallengeCleanup, onError, ...clientOptions })` — Issues/loads and persists account key, domain key, account URL, and certificate, optionally runs the HTTP-01 challenge responder, and returns `{ key, cert, httpServer, checkAndRenew, startRenewal, stop }`.
- `startChallengeHttpServer({ port })(challenges)` — Starts an HTTP server serving `/.well-known/acme-challenge/<token>` from `challenges` Map and redirecting other traffic to `https://`.

### Persistence & Renewal Helpers

- `ensureStateDir(stateDir)` — Validates and creates the state directory with `0o700` permissions.
- `loadOrCreateKey(generate)(path)` — Loads a PKCS#8 private key from `path`, or generates and atomically writes one (`0o600`).
- `loadOrCreateAccount({ client, accountKey, contact, termsOfServiceAgreed })(accountPath)` — Loads `{ url }` from `accountPath`, or registers and atomically saves a new ACME account (`0o600`).
- `readCert(certPath)` — Reads a PEM certificate from disk (returns `""` if missing).
- `isCertFresh(renewBeforeDays)(pem)` — Returns `true` if the X.509 certificate is valid for more than `renewBeforeDays` days (default `30`).
- `loadOrRenewCertificate({ renewBeforeDays })({ certPath, renew })` — Reuses a fresh certificate from disk, or calls `renew()` and atomically saves `fullchain.pem` (`0o644`).
- `writeAtomic({ path, mode })(content)` — Atomically writes `<path>.tmp` and renames to `path`.
- `exportPrivatePem(key)` — Exports a `KeyObject` private key as PKCS#8 PEM.

### ACME Server (`createAcmeServer`)

- `createAcmeServer({ port, host, httpHost, httpPort, certValidityDays, fetch })` (exported from `@grucloud/acme` and `@grucloud/acme/acmeServer`) — Starts a local in-process RFC 8555 ACME v2 test server supporting HTTP-01 and X.509 v3 certificate signing without Docker. Returns `{ url, directoryUrl, port, caCertPem, server, close }`.

### Crypto & Low-Level Exports

- `generateAccountKey()` — Returns a promise of an EC P-384 key pair.
- `generateDomainKey({ type, namedCurve, modulusLength })` — Returns a promise of an EC (`P-384`, `P-521`) or RSA (`>= 3072`) key pair. Invalid options throw at once.
- `createCsr({ domains, domainKey })` — Returns `Promise<{ der, base64url, pem }>`.
- `signJws({ payload, url, nonce, accountKey, accountUrl })` — Builds a flattened RFC 8555 JWS object.
- `publicJwkOf(key)`, `jwkThumbprint(key)`, `keyAuthorization({ token, accountKey })`, `dns01Value({ token, accountKey })`, `pemToLeafDerBase64Url(pem)`, `toBase64Url(input)`.
- `fetchDirectory({ directoryUrl, fetch, timeoutMs, maxResponseBytes, allowInsecureHttp })`.
- `LETS_ENCRYPT_STAGING`, `LETS_ENCRYPT_PRODUCTION`.

## Testing & Coverage

```bash
# Unit & mock-ACME test suite
npm test

# Enforce 100% line, branch, and function coverage
npm run test:coverage
```

## Contributing & Code Style

All pipelines in this repository follow the [GruCloud Rubico skill](https://github.com/grucloud/skills/blob/main/skills/rubico/SKILL.md) (see [AGENTS.md](./AGENTS.md)):

```bash
npx skills add grucloud/skills
```
