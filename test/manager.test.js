import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createPublicKey, verify } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { text } from "node:stream/consumers";
import { test } from "node:test";
import rubico from "rubico";
import {
  manageCertificate,
  startChallengeHttpServer,
} from "../index.js";

const { pipe } = rubico;

const makeSelfSignedCertPem = (days, cn = "managed.example") =>
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:P-384",
      "-nodes",
      "-keyout",
      "/dev/null",
      "-days",
      String(days),
      "-subj",
      `/CN=${cn}`,
    ],
    { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] },
  );

async function startMockAcmeForManager(context, { certDays = 90, verifyChallengeHttp } = {}) {
  let nonceSeq = 0;
  const activeNonces = new Set();
  const nextNonce = () => {
    const nonce = `mgr-nonce-${++nonceSeq}`;
    activeNonces.add(nonce);
    return nonce;
  };

  let baseUrl = "";
  let accountSeq = 0;
  let orderSeq = 0;
  let failNextOrder = false;
  const accounts = new Map();
  const orders = new Map();
  const authzs = new Map();
  const challenges = new Map();
  const certificates = new Map();
  const presentedTokens = [];

  const sendJson = (res, status, body, extraHeaders = {}) => {
    res.writeHead(status, {
      "Content-Type": "application/json",
      "Replay-Nonce": nextNonce(),
      ...extraHeaders,
    });
    res.end(body === null ? "" : JSON.stringify(body));
  };

  const server = createServer(async (req, res) => {
    try {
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
    const jws = JSON.parse(rawBody);
    const header = JSON.parse(Buffer.from(jws.protected, "base64url").toString("utf8"));
    assert.ok(activeNonces.delete(header.nonce));
    const publicKey = header.kid
      ? accounts.get(header.kid).publicKey
      : createPublicKey({ key: header.jwk, format: "jwk" });
    const hash = { ES384: "sha384", ES512: "sha512", RS256: "sha256" }[header.alg];
    assert.equal(
      verify(
        hash,
        Buffer.from(`${jws.protected}.${jws.payload}`),
        { key: publicKey, dsaEncoding: header.alg.startsWith("ES") ? "ieee-p1363" : undefined },
        Buffer.from(jws.signature, "base64url"),
      ),
      true,
    );
    const payload = jws.payload === "" ? "" : JSON.parse(Buffer.from(jws.payload, "base64url").toString("utf8"));

    if (req.url === "/new-account") {
      const accountUrl = `${baseUrl}/acct/${++accountSeq}`;
      accounts.set(accountUrl, { publicKey, contact: payload.contact });
      sendJson(res, 201, { status: "valid", contact: payload.contact }, { Location: accountUrl });
      return;
    }

    if (req.url === "/new-order") {
      if (failNextOrder) {
        failNextOrder = false;
        sendJson(res, 500, { detail: "Simulated renewal outage" });
        return;
      }
      const id = ++orderSeq;
      const orderUrl = `${baseUrl}/order/${id}`;
      const authzUrls = payload.identifiers.map((identifier, idx) => {
        const authzUrl = `${baseUrl}/authz/${id}-${idx}`;
        const token = `mgr-tok-${id}-${idx}`;
        const httpChallengeUrl = `${authzUrl}/http`;
        const authz = {
          status: "pending",
          identifier,
          challenges: [{ type: "http-01", url: httpChallengeUrl, status: "pending", token }],
        };
        authzs.set(authzUrl, { authz, orderUrl });
        challenges.set(httpChallengeUrl, authzUrl);
        return authzUrl;
      });
      const order = {
        status: "pending",
        identifiers: payload.identifiers,
        authorizations: authzUrls,
        finalize: `${orderUrl}/finalize`,
      };
      orders.set(orderUrl, { order, certUrl: `${baseUrl}/cert/${id}` });
      sendJson(res, 201, order, { Location: orderUrl });
      return;
    }

    if (authzs.has(url)) {
      const entry = authzs.get(url);
      if (entry.authz.status === "processing") {
        const challenge = entry.authz.challenges[0];
        if (verifyChallengeHttp) {
          const served = await verifyChallengeHttp(challenge.token);
          presentedTokens.push({ token: challenge.token, served });
        }
        entry.authz.status = "valid";
        challenge.status = "valid";
        orders.get(entry.orderUrl).order.status = "ready";
      }
      sendJson(res, 200, entry.authz, { "Retry-After": "0" });
      return;
    }

    if (challenges.has(url)) {
      const authzUrl = challenges.get(url);
      const entry = authzs.get(authzUrl);
      entry.authz.status = "processing";
      entry.authz.challenges[0].status = "processing";
      sendJson(res, 200, entry.authz.challenges[0]);
      return;
    }

    if (url.endsWith("/finalize")) {
      const orderUrl = url.slice(0, -"/finalize".length);
      const entry = orders.get(orderUrl);
      entry.order.status = "valid";
      entry.order.certificate = entry.certUrl;
      certificates.set(entry.certUrl, makeSelfSignedCertPem(certDays, entry.order.identifiers[0].value));
      sendJson(res, 200, entry.order);
      return;
    }

    if (orders.has(url)) {
      sendJson(res, 200, orders.get(url).order, { "Retry-After": "0" });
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

      sendJson(res, 404, { detail: "Not found" });
    } catch (err) {
      if (!res.headersSent) res.writeHead(500);
      res.end(String(err));
    }
  });

  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address();
  baseUrl = `http://127.0.0.1:${port}`;
  context.after(() => new Promise((resolve) => {
    server.closeAllConnections();
    server.close(resolve);
  }));

  return {
    directoryUrl: `${baseUrl}/directory`,
    accounts,
    presentedTokens,
    setFailNextOrder: (value) => { failNextOrder = value; },
  };
}

test("startChallengeHttpServer serves challenges, 404s unknown tokens, and redirects other paths", async (context) => {
  assert.equal(typeof startChallengeHttpServer(), "function");
  const challenges = new Map([["abc-token", "abc-token.thumbprint"]]);
  const server = await pipe(challenges, [startChallengeHttpServer({ port: 0 })]);
  context.after(() => new Promise((resolve) => {
    server.closeAllConnections();
    server.close(resolve);
  }));
  const { port } = server.address();

  const hit = await globalThis.fetch(`http://127.0.0.1:${port}/.well-known/acme-challenge/abc-token`);
  assert.equal(hit.status, 200);
  assert.equal(await hit.text(), "abc-token.thumbprint");

  const miss = await globalThis.fetch(`http://127.0.0.1:${port}/.well-known/acme-challenge/missing`);
  assert.equal(miss.status, 404);
  assert.equal(await miss.text(), "Not found");

  const redir = await globalThis.fetch(`http://127.0.0.1:${port}/hello?x=1`, { redirect: "manual" });
  assert.equal(redir.status, 301);
  assert.equal(redir.headers.get("location"), `https://127.0.0.1:${port}/hello?x=1`);
});

test("manageCertificate validates domains, contact, and stateDir", async (context) => {
  const stateDir = mkdtempSync(join(tmpdir(), "acme-mgr-val-"));
  context.after(() => rmSync(stateDir, { recursive: true, force: true }));

  await assert.rejects(
    () => manageCertificate({ domains: [], contact: ["ops@a.example"], stateDir }),
    /domains is required/,
  );
  await assert.rejects(
    () => manageCertificate({ domains: ["a.example"], contact: [], stateDir }),
    /contact is required/,
  );
  await assert.rejects(
    () => manageCertificate({ domains: ["a.example"], contact: ["ops@a.example"], stateDir: "" }),
    /stateDir is required/,
  );
});

test("manageCertificate issues, serves HTTP-01 challenges, reuses, renews, and schedules renewal", async (context) => {
  const stateDir = mkdtempSync(join(tmpdir(), "acme-mgr-life-"));
  context.after(() => rmSync(stateDir, { recursive: true, force: true }));

  // Reserve an ephemeral port by checking after httpServer binds
  let challengePort = 0;
  const acme = await startMockAcmeForManager(context, {
    certDays: 90,
    verifyChallengeHttp: async (token) => {
      if (!challengePort) return "";
      const res = await globalThis.fetch(`http://127.0.0.1:${challengePort}/.well-known/acme-challenge/${token}`);
      assert.equal(res.status, 200);
      return res.text();
    },
  });

  // Start a standalone HTTP-01 responder via manageCertificate with ephemeral port 0
  const managed = await manageCertificate({
    domains: ["managed.example"],
    contact: ["ops@managed.example", "mailto:sec@managed.example"],
    stateDir,
    directoryUrl: acme.directoryUrl,
    pollIntervalMs: 1,
    httpPort: 0,
    renewBeforeDays: 30,
    checkIntervalMs: 15,
  });
  context.after(() => managed.stop());
  assert.ok(managed.httpServer);
  challengePort = managed.httpServer.address().port;
  assert.match(managed.key, /^-----BEGIN PRIVATE KEY-----/);
  assert.match(managed.cert, /^-----BEGIN CERTIFICATE-----/);
  assert.deepEqual([...acme.accounts.values()][0].contact, [
    "mailto:ops@managed.example",
    "mailto:sec@managed.example",
  ]);

  // Existing cert has 90 days remaining (> 30): checkAndRenew skips renewal
  assert.equal(await managed.checkAndRenew(), false);

  // Write a nearly-expiring cert (5 days left < 30): checkAndRenew renews and notifies callback
  const stalePem = makeSelfSignedCertPem(5, "managed.example");
  await writeFile(join(stateDir, "fullchain.pem"), stalePem, "utf8");

  const renewedEvents = [];
  const renewed = await managed.checkAndRenew((ctx) => renewedEvents.push(ctx));
  assert.equal(renewed, true);
  assert.equal(renewedEvents.length, 1);
  assert.equal(renewedEvents[0].key, managed.key);
  assert.match(renewedEvents[0].cert, /^-----BEGIN CERTIFICATE-----/);

  // startRenewal runs periodically and triggers default onError when renewal fails
  await writeFile(join(stateDir, "fullchain.pem"), stalePem, "utf8");
  acme.setFailNextOrder(true);
  const errors = [];
  const origConsoleError = console.error;
  console.error = (...args) => errors.push(args.join(" "));
  try {
    managed.startRenewal(() => {});
    for (let i = 0; i < 40 && errors.length === 0; i += 1) {
      await new Promise((r) => setTimeout(r, 10));
    }
  } finally {
    console.error = origConsoleError;
    await managed.stop();
  }
  assert.ok(errors.some((msg) => msg.includes("ACME renewal failed:")));

  // Verify custom onChallenge/onChallengeCleanup hooks skip starting httpServer
  challengePort = 0;
  const stateDir2 = mkdtempSync(join(tmpdir(), "acme-mgr-custom-"));
  context.after(() => rmSync(stateDir2, { recursive: true, force: true }));
  const customHookEvents = [];
  const managedCustom = await manageCertificate({
    domains: ["custom.example"],
    contact: ["mailto:custom@custom.example"],
    stateDir: stateDir2,
    directoryUrl: acme.directoryUrl,
    pollIntervalMs: 1,
    onChallenge: (info) => customHookEvents.push(["present", info.token]),
    onChallengeCleanup: (info) => customHookEvents.push(["cleanup", info.token]),
    checkIntervalMs: 15,
    onError: (err) => customHookEvents.push(["err", err.message]),
  });
  context.after(() => managedCustom.stop());
  assert.equal(managedCustom.httpServer, null);
  assert.equal(customHookEvents[0][0], "present");
  assert.equal(customHookEvents[1][0], "cleanup");
  await managedCustom.stop();

  // Re-test default HTTP-01 server with real HTTP fetch verification via pre-started challenge server + manageCertificate reload
  const stateDir3 = mkdtempSync(join(tmpdir(), "acme-mgr-http01-"));
  context.after(() => rmSync(stateDir3, { recursive: true, force: true }));
  const managedDefaultPort0 = await manageCertificate({
    domains: ["http01.example"],
    contact: ["http01@http01.example"],
    stateDir: stateDir3,
    directoryUrl: acme.directoryUrl,
    pollIntervalMs: 1,
    httpPort: 0,
  });
  context.after(() => managedDefaultPort0.stop());
  challengePort = managedDefaultPort0.httpServer.address().port;
  acme.presentedTokens.length = 0;
  await writeFile(join(stateDir3, "fullchain.pem"), stalePem, "utf8");
  assert.equal(await managedDefaultPort0.checkAndRenew(), true);
  assert.equal(acme.presentedTokens.length, 1);
  assert.ok(acme.presentedTokens[0].served.startsWith(`${acme.presentedTokens[0].token}.`));
  await managedDefaultPort0.stop();
});
