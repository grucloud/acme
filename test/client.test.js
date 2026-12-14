import assert from "node:assert/strict";
import { createPublicKey, verify } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { text } from "node:stream/consumers";
import { test } from "node:test";
import {
  createAcmeClient,
  dns01Value,
  generateAccountKey,
  generateDomainKey,
  keyAuthorization,
} from "../index.js";

// Minimal local RFC 8555 ACME test server verifying JWS signatures & replay nonces
async function startMockAcme(context, { failChallengeFor, injectBadNonceOn = [] } = {}) {
  let nonceSeq = 0;
  const activeNonces = new Set();
  const nextNonce = () => {
    const nonce = `nonce-${++nonceSeq}`;
    activeNonces.add(nonce);
    return nonce;
  };

  let baseUrl = "";
  let accountSeq = 0;
  let orderSeq = 0;
  const accounts = new Map();
  const orders = new Map();
  const authzs = new Map();
  const challenges = new Map();
  const certificates = new Map();
  const revocations = [];
  const badNonceRemaining = new Set(injectBadNonceOn);

  const sendJson = (res, status, body, extraHeaders = {}) => {
    res.writeHead(status, {
      "Content-Type": "application/json",
      "Replay-Nonce": nextNonce(),
      ...extraHeaders,
    });
    res.end(body === null ? "" : JSON.stringify(body));
  };

  const verifyRequestJws = (rawBody, expectedUrl) => {
    const jws = JSON.parse(rawBody);
    const header = JSON.parse(Buffer.from(jws.protected, "base64url").toString("utf8"));
    assert.equal(header.url, expectedUrl);

    if (!activeNonces.delete(header.nonce)) {
      return { badNonce: true };
    }

    const publicKey = header.kid
      ? accounts.get(header.kid).publicKey
      : createPublicKey({ key: header.jwk, format: "jwk" });

    const valid = verify(
      "sha256",
      Buffer.from(`${jws.protected}.${jws.payload}`),
      { key: publicKey, dsaEncoding: header.alg === "ES256" ? "ieee-p1363" : undefined },
      Buffer.from(jws.signature, "base64url"),
    );
    assert.equal(valid, true);

    const payload = jws.payload === "" ? "" : JSON.parse(Buffer.from(jws.payload, "base64url").toString("utf8"));
    return { badNonce: false, header, payload, publicKey };
  };

  const server = createServer(async (req, res) => {
    const url = `${baseUrl}${req.url}`;

    if (req.method === "GET" && req.url === "/directory") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        newNonce: `${baseUrl}/new-nonce`,
        newAccount: `${baseUrl}/new-account`,
        newOrder: `${baseUrl}/new-order`,
        revokeCert: `${baseUrl}/revoke-cert`,
      }));
      return;
    }

    if (req.method === "HEAD" && req.url === "/new-nonce") {
      res.writeHead(200, { "Replay-Nonce": nextNonce(), "Cache-Control": "no-store" });
      res.end();
      return;
    }

    const rawBody = await text(req);
    const verified = verifyRequestJws(rawBody, url);

    if (verified.badNonce || badNonceRemaining.delete(req.url)) {
      sendJson(res, 400, {
        type: "urn:ietf:params:acme:error:badNonce",
        detail: "JWS has an invalid anti-replay nonce",
      });
      return;
    }

    const { payload, publicKey } = verified;

    if (req.url === "/new-account") {
      const accountUrl = `${baseUrl}/acct/${++accountSeq}`;
      const account = { status: "valid", contact: payload.contact ?? [], orders: `${accountUrl}/orders` };
      accounts.set(accountUrl, { account, publicKey });
      sendJson(res, 201, account, { Location: accountUrl });
      return;
    }

    if (req.url === "/new-order") {
      const id = ++orderSeq;
      const orderUrl = `${baseUrl}/order/${id}`;
      const authzUrls = payload.identifiers.map((identifier, idx) => {
        const authzUrl = `${baseUrl}/authz/${id}-${idx}`;
        const token = `tok-${id}-${idx}`;
        const httpChallengeUrl = `${authzUrl}/http`;
        const dnsChallengeUrl = `${authzUrl}/dns`;
        const authz = {
          status: "pending",
          identifier,
          challenges: [
            { type: "http-01", url: httpChallengeUrl, status: "pending", token },
            { type: "dns-01", url: dnsChallengeUrl, status: "pending", token },
          ],
        };
        authzs.set(authzUrl, { authz, polls: 0 });
        challenges.set(httpChallengeUrl, authzUrl);
        challenges.set(dnsChallengeUrl, authzUrl);
        return authzUrl;
      });
      const order = {
        status: "pending",
        identifiers: payload.identifiers,
        authorizations: authzUrls,
        finalize: `${orderUrl}/finalize`,
      };
      orders.set(orderUrl, { order, polls: 0, certUrl: `${baseUrl}/cert/${id}` });
      sendJson(res, 201, order, { Location: orderUrl });
      return;
    }

    if (authzs.has(url)) {
      const entry = authzs.get(url);
      if (entry.authz.status === "processing") {
        entry.polls += 1;
        if (entry.polls >= 1) {
          if (entry.authz.identifier.value === failChallengeFor) {
            entry.authz.status = "invalid";
            entry.authz.challenges[0].status = "invalid";
            entry.authz.challenges[0].error = {
              type: "urn:ietf:params:acme:error:unauthorized",
              detail: `Invalid response from ${failChallengeFor}`,
            };
          } else {
            entry.authz.status = "valid";
            entry.authz.challenges.forEach((c) => { c.status = "valid"; });
          }
        }
      }
      sendJson(res, 200, entry.authz, { "Retry-After": "0" });
      return;
    }

    if (challenges.has(url)) {
      const authzUrl = challenges.get(url);
      const entry = authzs.get(authzUrl);
      entry.authz.status = "processing";
      const challenge = entry.authz.challenges.find((c) => c.url === url);
      challenge.status = "processing";
      sendJson(res, 200, challenge);
      return;
    }

    if (url.endsWith("/finalize")) {
      const orderUrl = url.slice(0, -"/finalize".length);
      const entry = orders.get(orderUrl);
      assert.ok(payload.csr.length > 20);
      entry.order.status = "processing";
      sendJson(res, 200, entry.order);
      return;
    }

    if (orders.has(url)) {
      const entry = orders.get(url);
      if (entry.order.status === "processing") {
        entry.polls += 1;
        if (entry.polls >= 1) {
          entry.order.status = "valid";
          entry.order.certificate = entry.certUrl;
          certificates.set(
            entry.certUrl,
            `-----BEGIN CERTIFICATE-----\n${Buffer.from(`cert-for-${entry.order.identifiers.map((i) => i.value).join(",")}`).toString("base64")}\n-----END CERTIFICATE-----\n`,
          );
        }
      }
      sendJson(res, 200, entry.order, { "Retry-After": "0" });
      return;
    }

    if (certificates.has(url)) {
      res.writeHead(200, {
        "Content-Type": "application/pem-certificate-chain",
        "Replay-Nonce": nextNonce(),
      });
      res.end(certificates.get(url));
      return;
    }

    if (req.url === "/revoke-cert") {
      revocations.push(payload);
      sendJson(res, 200, null);
      return;
    }

    sendJson(res, 404, { type: "urn:ietf:params:acme:error:malformed", detail: `Unknown endpoint ${req.url}` });
  });

  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address();
  baseUrl = `http://127.0.0.1:${port}`;
  context.after(() => new Promise((resolve) => server.close(resolve)));

  return { directoryUrl: `${baseUrl}/directory`, revocations };
}

test("obtainCertificate completes full http-01 flow for multiple domains", async (context) => {
  const { directoryUrl } = await startMockAcme(context);
  const client = await createAcmeClient({ directoryUrl, pollIntervalMs: 1 });
  assert.ok(client.directory.newNonce);
  assert.ok(client.directory.newAccount);
  assert.ok(client.directory.newOrder);
  assert.ok(client.directory.revokeCert);
  assert.equal(client.getDirectory(), client.directory);
  const accountKey = generateAccountKey();
  const domainKey = generateDomainKey();

  const { url: accountUrl, account } = await client.createAccount({
    accountKey,
    contact: ["mailto:ops@example.com"],
  });
  assert.equal(account.status, "valid");

  const presented = [];
  const cleaned = [];
  const result = await client.obtainCertificate({
    accountKey,
    accountUrl,
    domains: ["example.com", "www.example.com"],
    domainKey,
    challengeType: "http-01",
    onChallenge: (info) => {
      presented.push(info);
    },
    onChallengeCleanup: (info) => {
      cleaned.push(info.domain);
    },
  });

  assert.equal(presented.length, 2);
  assert.deepEqual(presented.map((p) => p.domain), ["example.com", "www.example.com"]);
  for (const item of presented) {
    assert.equal(item.keyAuthorization, keyAuthorization({ token: item.token, accountKey }));
  }
  assert.deepEqual(cleaned, ["example.com", "www.example.com"]);
  assert.equal(result.order.status, "valid");
  assert.match(result.certificate, /^-----BEGIN CERTIFICATE-----/);
  assert.equal(result.domainKey, domainKey);
});

test("obtainCertificate completes dns-01 challenge flow and generates a key when omitted", async (context) => {
  const { directoryUrl } = await startMockAcme(context);
  const client = await createAcmeClient({ directoryUrl, pollIntervalMs: 1 });
  const accountKey = generateAccountKey();
  const { url: accountUrl } = await client.createAccount({ accountKey });

  const dnsRecords = [];
  const result = await client.obtainCertificate({
    accountKey,
    accountUrl,
    domains: ["tadispo.example"],
    challengeType: "dns-01",
    onChallenge: ({ domain, token, dns01 }) => {
      dnsRecords.push({ domain, dns01, expected: dns01Value({ token, accountKey }) });
    },
  });

  assert.equal(dnsRecords.length, 1);
  assert.equal(dnsRecords[0].dns01, dnsRecords[0].expected);
  assert.ok(result.domainKey.privateKey);
  assert.equal(result.order.status, "valid");
});

test("client automatically retries once on badNonce", async (context) => {
  const { directoryUrl } = await startMockAcme(context, { injectBadNonceOn: ["/new-order"] });
  const client = await createAcmeClient({ directoryUrl, pollIntervalMs: 1 });
  const accountKey = generateAccountKey();
  const { url: accountUrl } = await client.createAccount({ accountKey });

  const { order } = await client.createOrder({
    accountKey,
    accountUrl,
    domains: ["retry.example"],
  });
  assert.equal(order.status, "pending");
});

test("obtainCertificate cleans up challenges and rejects when authorization fails", async (context) => {
  const { directoryUrl } = await startMockAcme(context, { failChallengeFor: "bad.example" });
  const client = await createAcmeClient({ directoryUrl, pollIntervalMs: 1 });
  const accountKey = generateAccountKey();
  const { url: accountUrl } = await client.createAccount({ accountKey });

  const cleaned = [];
  await assert.rejects(
    () =>
      client.obtainCertificate({
        accountKey,
        accountUrl,
        domains: ["bad.example"],
        onChallengeCleanup: ({ domain }) => cleaned.push(domain),
      }),
    /Invalid response from bad\.example/,
  );
  assert.deepEqual(cleaned, ["bad.example"]);
});

test("revokeCertificate sends leaf DER base64url to revokeCert endpoint", async (context) => {
  const { directoryUrl, revocations } = await startMockAcme(context);
  const client = await createAcmeClient({ directoryUrl, pollIntervalMs: 1 });
  const accountKey = generateAccountKey();
  const { url: accountUrl } = await client.createAccount({ accountKey });

  const leafBytes = Buffer.from("sample-leaf-der");
  const pem = `-----BEGIN CERTIFICATE-----\n${leafBytes.toString("base64")}\n-----END CERTIFICATE-----\n`;
  const response = await client.revokeCertificate({
    accountKey,
    accountUrl,
    certificatePem: pem,
    reason: 4,
  });

  assert.equal(response.status, 200);
  assert.deepEqual(revocations, [{ certificate: leafBytes.toString("base64url"), reason: 4 }]);
});
