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
async function startMockAcme(
  context,
  {
    failChallengeFor,
    injectBadNonceOn = [],
    omitLocationOn = [],
    injectChallengeToken,
    delayOrderReady = false,
    pollsBeforeValid = 1,
    retryAfterHeader = "0",
    overrideDirectory,
    overrideAuthzUrl,
    overrideFinalizeUrl,
    errorResponseOn = {},
    redirectOn = [],
    stallOn = [],
    overrideAccountLocation,
    overrideOrderLocation,
    injectReplayNonce,
    initialAuthzStatus,
    overrideCertificateBody,
    overrideCertificateContentType,
    omitCertificateUrl = false,
    invalidatePriorNoncesOnBadNonce = false,
    failOrderOnPoll = false,
    failOrderWithoutDetail = false,
    omitFinalizeOnOrderPoll = false,
    immediateValidOrder = false,
  } = {},
) {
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
  const badNonceRemaining = [...injectBadNonceOn];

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

    const hashByAlg = { ES384: "sha384", ES512: "sha512", RS256: "sha256" };
    const hash = hashByAlg[header.alg];
    assert.ok(hash, `Unexpected JWS alg: ${header.alg}`);
    const valid = verify(
      hash,
      Buffer.from(`${jws.protected}.${jws.payload}`),
      { key: publicKey, dsaEncoding: header.alg.startsWith("ES") ? "ieee-p1363" : undefined },
      Buffer.from(jws.signature, "base64url"),
    );
    assert.equal(valid, true);

    const payload = jws.payload === "" ? "" : JSON.parse(Buffer.from(jws.payload, "base64url").toString("utf8"));
    return { badNonce: false, header, payload, publicKey };
  };

  const server = createServer(async (req, res) => {
    const url = `${baseUrl}${req.url}`;

    if (stallOn.includes(req.url)) {
      const timer = setTimeout(() => {
        if (!res.writableEnded) {
          sendJson(res, 200, { status: "valid" }, { Location: `${baseUrl}/acct/stalled` });
        }
      }, 200);
      timer.unref();
      return;
    }

    if (redirectOn.includes(req.url)) {
      res.writeHead(302, { Location: `${baseUrl}/redirected` });
      res.end();
      return;
    }

    if (errorResponseOn[req.url]) {
      const custom = errorResponseOn[req.url];
      res.writeHead(custom.status, {
        "Content-Type": custom.contentType ?? "text/plain",
        "Replay-Nonce": nextNonce(),
      });
      res.end(custom.body);
      return;
    }

    if (req.method === "GET" && req.url === "/directory") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        newNonce: `${baseUrl}/new-nonce`,
        newAccount: `${baseUrl}/new-account`,
        newOrder: `${baseUrl}/new-order`,
        revokeCert: `${baseUrl}/revoke-cert`,
        ...overrideDirectory,
      }));
      return;
    }

    if (req.method === "HEAD" && req.url === "/new-nonce") {
      res.writeHead(200, {
        "Replay-Nonce": injectReplayNonce ?? nextNonce(),
        "Cache-Control": "no-store",
      });
      res.end();
      return;
    }

    const rawBody = await text(req);
    const verified = verifyRequestJws(rawBody, url);

    const badIdx = badNonceRemaining.indexOf(req.url);
    if (verified.badNonce || badIdx !== -1) {
      if (badIdx !== -1) badNonceRemaining.splice(badIdx, 1);
      if (invalidatePriorNoncesOnBadNonce) activeNonces.clear();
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
      const locationValue = overrideAccountLocation ?? accountUrl;
      const extraHeaders = omitLocationOn.includes("/new-account") ? {} : { Location: locationValue };
      sendJson(res, 201, account, extraHeaders);
      return;
    }

    if (req.url === "/new-order") {
      const id = ++orderSeq;
      const orderUrl = `${baseUrl}/order/${id}`;
      const authzUrls = payload.identifiers.map((identifier, idx) => {
        const authzUrl = overrideAuthzUrl ?? `${baseUrl}/authz/${id}-${idx}`;
        const token = injectChallengeToken ?? `tok-${id}-${idx}`;
        const httpChallengeUrl = `${authzUrl}/http`;
        const dnsChallengeUrl = `${authzUrl}/dns`;
        const authz = {
          status: initialAuthzStatus ?? "pending",
          identifier,
          challenges: [
            { type: "http-01", url: httpChallengeUrl, status: initialAuthzStatus ?? "pending", token },
            { type: "dns-01", url: dnsChallengeUrl, status: initialAuthzStatus ?? "pending", token },
          ],
        };
        authzs.set(authzUrl, { authz, polls: 0, orderUrl });
        challenges.set(httpChallengeUrl, authzUrl);
        challenges.set(dnsChallengeUrl, authzUrl);
        return authzUrl;
      });
      const order = {
        status: immediateValidOrder ? "valid" : "pending",
        identifiers: payload.identifiers,
        authorizations: authzUrls,
        finalize: overrideFinalizeUrl ?? `${orderUrl}/finalize`,
        ...(immediateValidOrder ? { certificate: `${baseUrl}/cert/${id}` } : {}),
      };
      if (immediateValidOrder) {
        certificates.set(
          `${baseUrl}/cert/${id}`,
          `-----BEGIN CERTIFICATE-----\n${Buffer.from("pre-valid-cert").toString("base64")}\n-----END CERTIFICATE-----\n`,
        );
      }
      orders.set(orderUrl, { order, polls: 0, readyPolls: 0, finalized: false, certUrl: `${baseUrl}/cert/${id}` });
      const locationValue = overrideOrderLocation ?? orderUrl;
      const extraHeaders = omitLocationOn.includes("/new-order") ? {} : { Location: locationValue };
      sendJson(res, 201, order, extraHeaders);
      return;
    }

    if (authzs.has(url)) {
      const entry = authzs.get(url);
      if (entry.authz.status === "processing") {
        entry.polls += 1;
        if (entry.polls >= pollsBeforeValid) {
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
            const orderEntry = orders.get(entry.orderUrl);
            if (orderEntry && !delayOrderReady) {
              const allValid = orderEntry.order.authorizations.every((aUrl) => authzs.get(aUrl)?.authz.status === "valid");
              if (allValid) {
                orderEntry.order.status = "ready";
              }
            }
          }
        }
      }
      const headerValue = typeof retryAfterHeader === "function" ? retryAfterHeader() : retryAfterHeader;
      const pollHeaders = headerValue === "" ? {} : { "Retry-After": headerValue };
      sendJson(res, 200, entry.authz, pollHeaders);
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
      if (entry.order.status !== "ready") {
        sendJson(res, 403, {
          type: "urn:ietf:params:acme:error:orderNotReady",
          detail: "Order's status is not \"ready\"",
        });
        return;
      }
      assert.ok(payload.csr.length > 20);
      entry.finalized = true;
      entry.order.status = "processing";
      sendJson(res, 200, entry.order);
      return;
    }

    if (orders.has(url)) {
      const entry = orders.get(url);
      if (delayOrderReady && entry.order.status === "pending") {
        const allValid = entry.order.authorizations.every((aUrl) => authzs.get(aUrl)?.authz.status === "valid");
        if (allValid) {
          entry.readyPolls += 1;
          if (entry.readyPolls >= 2) {
            entry.order.status = "ready";
          }
        }
      } else if (entry.order.status === "processing") {
        entry.polls += 1;
        if (entry.polls >= 1) {
          if (failOrderOnPoll) {
            entry.order.status = "invalid";
            if (!failOrderWithoutDetail) {
              entry.order.error = { type: "urn:ietf:params:acme:error:serverInternal", detail: "CA issuance failed" };
            }
          } else {
            entry.order.status = "valid";
            if (!omitCertificateUrl) {
              entry.order.certificate = entry.certUrl;
            }
            certificates.set(
              entry.certUrl,
              overrideCertificateBody ??
                `-----BEGIN CERTIFICATE-----\n${Buffer.from(`cert-for-${entry.order.identifiers.map((i) => i.value).join(",")}`).toString("base64")}\n-----END CERTIFICATE-----\n`,
            );
          }
        }
      }
      const orderResponse = omitFinalizeOnOrderPoll
        ? { ...entry.order, finalize: undefined }
        : entry.order;
      const headerValue = typeof retryAfterHeader === "function" ? retryAfterHeader() : retryAfterHeader;
      const pollHeaders = headerValue === "" ? {} : { "Retry-After": headerValue };
      sendJson(res, 200, orderResponse, pollHeaders);
      return;
    }

    if (certificates.has(url)) {
      res.writeHead(200, {
        "Content-Type": overrideCertificateContentType ?? "application/pem-certificate-chain",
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
  context.after(() => new Promise((resolve) => {
    server.closeAllConnections?.();
    server.close(resolve);
  }));

  return { directoryUrl: `${baseUrl}/directory`, revocations, baseUrl };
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

test("rejects non-loopback http directory URLs unless allowInsecureHttp is enabled", async () => {
  const mockFetch = async () => {
    throw new Error("should not be called");
  };
  await assert.rejects(
    () => createAcmeClient({ directoryUrl: "http://acme.example/directory", fetch: mockFetch }),
    /https|insecure/i,
  );
});

test("rejects cross-origin server URLs (SSRF protection) and disables HTTP redirects", async (context) => {
  const { directoryUrl: badDirUrl } = await startMockAcme(context, {
    overrideDirectory: { newOrder: "http://169.254.169.254/latest/meta-data" },
  });
  const badClient = await createAcmeClient({ directoryUrl: badDirUrl, pollIntervalMs: 1 });
  const accountKey = generateAccountKey();
  const { url: accountUrl } = await badClient.createAccount({ accountKey });
  await assert.rejects(
    () => badClient.createOrder({ accountKey, accountUrl, domains: ["ssrf.example"] }),
    /origin/i,
  );

  const { directoryUrl: badAuthzDir } = await startMockAcme(context, {
    overrideAuthzUrl: "http://169.254.169.254/latest/meta-data",
  });
  const badAuthzClient = await createAcmeClient({ directoryUrl: badAuthzDir, pollIntervalMs: 1 });
  const { url: acct2 } = await badAuthzClient.createAccount({ accountKey });
  const { order } = await badAuthzClient.createOrder({ accountKey, accountUrl: acct2, domains: ["ssrf2.example"] });
  await assert.rejects(
    () => badAuthzClient.getAuthorizations({ accountKey, accountUrl: acct2, order }),
    /origin/i,
  );

  const { directoryUrl: redirDir } = await startMockAcme(context, {
    redirectOn: ["/new-order"],
  });
  const fetchCalls = [];
  const wrappedFetch = (url, init) => {
    fetchCalls.push(init);
    return globalThis.fetch(url, init);
  };
  const redirClient = await createAcmeClient({ directoryUrl: redirDir, fetch: wrappedFetch, pollIntervalMs: 1 });
  const { url: acct3 } = await redirClient.createAccount({ accountKey });
  await assert.rejects(
    () => redirClient.createOrder({ accountKey, accountUrl: acct3, domains: ["redir.example"] }),
  );
  assert.ok(fetchCalls.every((init) => init?.redirect === "error"));
});

test("clamps excessive Retry-After delays to maxRetryDelayMs and times out stalled requests", async (context) => {
  const { directoryUrl } = await startMockAcme(context, { retryAfterHeader: "1", pollsBeforeValid: 2 });
  const client = await createAcmeClient({ directoryUrl, pollIntervalMs: 1, maxRetryDelayMs: 5 });
  const accountKey = generateAccountKey();
  const { url: accountUrl } = await client.createAccount({ accountKey });

  const start = Date.now();
  const result = await client.obtainCertificate({
    accountKey,
    accountUrl,
    domains: ["capped.example"],
    onChallenge: () => {},
  });
  assert.equal(result.order.status, "valid");
  assert.ok(Date.now() - start < 500);

  const { directoryUrl: stallDir } = await startMockAcme(context, { stallOn: ["/new-account"] });
  const stallClient = await createAcmeClient({ directoryUrl: stallDir, pollIntervalMs: 1, timeoutMs: 25 });
  await assert.rejects(
    () => stallClient.createAccount({ accountKey }),
    (err) => err.name === "TimeoutError" || /timeout|aborted/i.test(err.message),
  );
});

test("rejects invalid challenge tokens from ACME server before invoking onChallenge", async (context) => {
  const { directoryUrl } = await startMockAcme(context, { injectChallengeToken: "../../evil" });
  const client = await createAcmeClient({ directoryUrl, pollIntervalMs: 1 });
  const accountKey = generateAccountKey();
  const { url: accountUrl } = await client.createAccount({ accountKey });

  let called = false;
  await assert.rejects(
    () =>
      client.obtainCertificate({
        accountKey,
        accountUrl,
        domains: ["evil.example"],
        onChallenge: () => {
          called = true;
        },
      }),
    /token/i,
  );
  assert.equal(called, false);
});

test("handles concurrent getAuthorizations requests without nonce collisions", async (context) => {
  const { directoryUrl } = await startMockAcme(context, {
    injectBadNonceOn: ["/authz/1-0", "/authz/1-0", "/authz/1-1"],
  });
  const client = await createAcmeClient({ directoryUrl, pollIntervalMs: 1 });
  const accountKey = generateAccountKey();
  const { url: accountUrl } = await client.createAccount({ accountKey });
  const { order } = await client.createOrder({
    accountKey,
    accountUrl,
    domains: ["a.example", "b.example", "c.example", "d.example"],
  });

  const authzs = await client.getAuthorizations({ accountKey, accountUrl, order });
  assert.equal(authzs.length, 4);
});

test("preserves plain-text HTTP error bodies without corrupting Error properties", async (context) => {
  const { directoryUrl } = await startMockAcme(context, {
    errorResponseOn: {
      "/new-order": { status: 502, contentType: "text/plain", body: "Bad Gateway" },
    },
  });
  const client = await createAcmeClient({ directoryUrl, pollIntervalMs: 1 });
  const accountKey = generateAccountKey();
  const { url: accountUrl } = await client.createAccount({ accountKey });

  await assert.rejects(
    () => client.createOrder({ accountKey, accountUrl, domains: ["err.example"] }),
    (err) => {
      assert.equal(err.status, 502);
      assert.equal(err.message, "Bad Gateway");
      assert.equal(err.detail, "Bad Gateway");
      assert.equal(err["0"], undefined);
      return true;
    },
  );
});

test("rejects missing Location headers and missing accountUrl on kid endpoints", async (context) => {
  const { directoryUrl: noAcctLocDir } = await startMockAcme(context, {
    omitLocationOn: ["/new-account"],
  });
  const client1 = await createAcmeClient({ directoryUrl: noAcctLocDir, pollIntervalMs: 1 });
  const accountKey = generateAccountKey();
  await assert.rejects(() => client1.createAccount({ accountKey }), /Location/i);

  const { directoryUrl: noOrderLocDir } = await startMockAcme(context, {
    omitLocationOn: ["/new-order"],
  });
  const client2 = await createAcmeClient({ directoryUrl: noOrderLocDir, pollIntervalMs: 1 });
  const { url: accountUrl } = await client2.createAccount({ accountKey });
  await assert.rejects(
    () => client2.createOrder({ accountKey, accountUrl, domains: ["noloc.example"] }),
    /Location/i,
  );

  await assert.rejects(
    () => client2.createOrder({ accountKey, domains: ["nokid.example"] }),
    /accountUrl/i,
  );
});

test("waits for order status ready before calling finalize in obtainCertificate", async (context) => {
  const { directoryUrl } = await startMockAcme(context, { delayOrderReady: true });
  const client = await createAcmeClient({ directoryUrl, pollIntervalMs: 1 });
  const accountKey = generateAccountKey();
  const { url: accountUrl } = await client.createAccount({ accountKey });

  const result = await client.obtainCertificate({
    accountKey,
    accountUrl,
    domains: ["ready.example"],
    onChallenge: () => {},
  });
  assert.equal(result.order.status, "valid");
});

test("supports HTTP-date format in Retry-After header", async (context) => {
  const { directoryUrl } = await startMockAcme(context, {
    pollsBeforeValid: 2,
    retryAfterHeader: () => new Date(Date.now() + 20).toUTCString(),
  });
  const client = await createAcmeClient({ directoryUrl, pollIntervalMs: 800, maxRetryDelayMs: 200 });
  const accountKey = generateAccountKey();
  const { url: accountUrl } = await client.createAccount({ accountKey });

  const start = Date.now();
  const result = await client.obtainCertificate({
    accountKey,
    accountUrl,
    domains: ["httpdate.example"],
    onChallenge: () => {},
  });
  assert.equal(result.order.status, "valid");
  assert.ok(Date.now() - start < 500);
});

test("rejects directory without valid newNonce origin and URLs with embedded credentials", async () => {
  const mockFetch = async () => {
    throw new Error("fetch should not be called");
  };
  await assert.rejects(
    () =>
      createAcmeClient({
        directory: { newAccount: "http://127.0.0.1:9999/new-account" },
        fetch: mockFetch,
      }),
    /directory|origin|newNonce/i,
  );
  await assert.rejects(
    () =>
      createAcmeClient({
        directoryUrl: "https://user:secret@acme.example/directory",
        fetch: mockFetch,
      }),
    /credentials/i,
  );
});

test("enforces maxResponseBytes limit and rejects malformed Replay-Nonce headers", async (context) => {
  const { directoryUrl } = await startMockAcme(context, {
    errorResponseOn: {
      "/directory": {
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ pad: "x".repeat(512) }),
      },
    },
  });
  await assert.rejects(
    () => createAcmeClient({ directoryUrl, maxResponseBytes: 64 }),
    /exceeds|too large|size/i,
  );

  const { directoryUrl: badNonceDir } = await startMockAcme(context, {
    injectReplayNonce: "bad nonce with spaces!",
  });
  const badNonceClient = await createAcmeClient({ directoryUrl: badNonceDir, pollIntervalMs: 1 });
  const accountKey = generateAccountKey();
  await assert.rejects(() => badNonceClient.createAccount({ accountKey }), /nonce/i);
});

test("validates cross-origin Location headers and resolves relative Location paths", async (context) => {
  const accountKey = generateAccountKey();

  const { directoryUrl: evilLocDir } = await startMockAcme(context, {
    overrideAccountLocation: "https://evil.example/acct/1",
  });
  const evilClient = await createAcmeClient({ directoryUrl: evilLocDir, pollIntervalMs: 1 });
  await assert.rejects(() => evilClient.createAccount({ accountKey }), /origin/i);

  const { directoryUrl: relLocDir, baseUrl } = await startMockAcme(context, {
    overrideAccountLocation: "/acct/1",
    overrideOrderLocation: "/order/1",
  });
  const relClient = await createAcmeClient({ directoryUrl: relLocDir, pollIntervalMs: 1 });
  const { url: accountUrl } = await relClient.createAccount({ accountKey });
  assert.equal(accountUrl, `${baseUrl}/acct/1`);
  const { url: orderUrl } = await relClient.createOrder({
    accountKey,
    accountUrl,
    domains: ["relative.example"],
  });
  assert.equal(orderUrl, `${baseUrl}/order/1`);
});

test("createOrder normalizes Unicode and uppercase domains to deduplicated Punycode identifiers", async (context) => {
  const { directoryUrl } = await startMockAcme(context);
  const client = await createAcmeClient({ directoryUrl, pollIntervalMs: 1 });
  const accountKey = generateAccountKey();
  const { url: accountUrl } = await client.createAccount({ accountKey });

  const { order } = await client.createOrder({
    accountKey,
    accountUrl,
    domains: ["BÜCHER.EXAMPLE", "bücher.example"],
  });
  assert.deepEqual(order.identifiers, [{ type: "dns", value: "xn--bcher-kva.example" }]);
});

test("revokeCertificate rejects asynchronously on bad PEM/reason and supports domainKey JWK revocation", async (context) => {
  const { directoryUrl, revocations } = await startMockAcme(context);
  const client = await createAcmeClient({ directoryUrl, pollIntervalMs: 1 });
  const accountKey = generateAccountKey();
  const { url: accountUrl } = await client.createAccount({ accountKey });

  const badCall = client.revokeCertificate({
    accountKey,
    accountUrl,
    certificatePem: "not-a-pem",
  });
  assert.equal(badCall instanceof Promise, true);
  await assert.rejects(() => badCall, /Invalid PEM/);

  const leafBytes = Buffer.from("domain-key-revocation-der");
  const pem = `-----BEGIN CERTIFICATE-----\n${leafBytes.toString("base64")}\n-----END CERTIFICATE-----\n`;

  await assert.rejects(
    () => client.revokeCertificate({ accountKey, accountUrl, certificatePem: pem, reason: 7 }),
    /reason/i,
  );

  const domainKey = generateDomainKey();
  const res = await client.revokeCertificate({
    accountKey: domainKey,
    certificatePem: pem,
    reason: 1,
  });
  assert.equal(res.status, 200);
  assert.deepEqual(revocations, [{ certificate: leafBytes.toString("base64url"), reason: 1 }]);
});

test("runs onChallengeCleanup when onChallenge throws and guards maxPollAttempts <= 0", async (context) => {
  const { directoryUrl } = await startMockAcme(context, { pollsBeforeValid: 3 });
  const client = await createAcmeClient({ directoryUrl, pollIntervalMs: 1 });
  const accountKey = generateAccountKey();
  const { url: accountUrl } = await client.createAccount({ accountKey });

  const cleaned = [];
  await assert.rejects(
    () =>
      client.obtainCertificate({
        accountKey,
        accountUrl,
        domains: ["hookfail.example"],
        onChallenge: () => Promise.reject(new Error("DNS provider API failed")),
        onChallengeCleanup: ({ domain }) => cleaned.push(domain),
      }),
    /DNS provider API failed/,
  );
  assert.deepEqual(cleaned, ["hookfail.example"]);

  let postCount = 0;
  const guardedFetch = (url, init) => {
    postCount += 1;
    if (postCount > 12) {
      return Promise.reject(new Error("infinite poll recursion"));
    }
    return globalThis.fetch(url, init);
  };
  const zeroPollClient = await createAcmeClient({
    directoryUrl,
    fetch: guardedFetch,
    pollIntervalMs: 1,
    maxPollAttempts: 0,
  });
  await assert.rejects(
    () =>
      zeroPollClient.obtainCertificate({
        accountKey,
        accountUrl,
        domains: ["zeropoll.example"],
        onChallenge: () => {},
      }),
    /timed out/i,
  );
});

test("cancels oversized response stream and rejects JSON array directory/error responses cleanly", async (context) => {
  let streamCancelled = false;
  const oversizedFetch = async () =>
    new Response(
      new ReadableStream({
        pull(controller) {
          controller.enqueue(new Uint8Array(128).fill(65));
        },
        cancel() {
          streamCancelled = true;
        },
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );

  await assert.rejects(
    () => createAcmeClient({ directoryUrl: "https://acme.example/directory", fetch: oversizedFetch, maxResponseBytes: 64 }),
    /exceeds/i,
  );
  assert.equal(streamCancelled, true);

  const arrayDirFetch = async () =>
    new Response(JSON.stringify(["not", "a", "directory"]), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  await assert.rejects(
    () => createAcmeClient({ directoryUrl: "https://acme.example/directory", fetch: arrayDirFetch }),
    /directory|JSON object/i,
  );

  const { directoryUrl } = await startMockAcme(context, {
    errorResponseOn: {
      "/new-order": { status: 400, contentType: "application/json", body: JSON.stringify(["array-err"]) },
    },
  });
  const client = await createAcmeClient({ directoryUrl, pollIntervalMs: 1 });
  const accountKey = generateAccountKey();
  const { url: accountUrl } = await client.createAccount({ accountKey });
  await assert.rejects(
    () => client.createOrder({ accountKey, accountUrl, domains: ["arrerr.example"] }),
    (err) => {
      assert.equal(err.status, 400);
      assert.equal(err["0"], undefined);
      return true;
    },
  );
});

test("validates accountUrl origin on signedPost (prevents cross-origin kid injection)", async (context) => {
  const { directoryUrl } = await startMockAcme(context);
  const client = await createAcmeClient({ directoryUrl, pollIntervalMs: 1 });
  const accountKey = generateAccountKey();

  await assert.rejects(
    () =>
      client.createOrder({
        accountKey,
        accountUrl: "https://evil.example/acct/1",
        domains: ["kid-ssrf.example"],
      }),
    /origin/i,
  );
});

test("fails fast on terminal authorizations before onChallenge and validates downloaded PEM & certificate URL", async (context) => {
  const accountKey = generateAccountKey();

  const { directoryUrl: invalidAuthzDir } = await startMockAcme(context, {
    initialAuthzStatus: "invalid",
  });
  const client1 = await createAcmeClient({ directoryUrl: invalidAuthzDir, pollIntervalMs: 1 });
  const { url: acct1 } = await client1.createAccount({ accountKey });
  let onChallengeCalled = false;
  await assert.rejects(
    () =>
      client1.obtainCertificate({
        accountKey,
        accountUrl: acct1,
        domains: ["already-invalid.example"],
        onChallenge: () => {
          onChallengeCalled = true;
        },
      }),
    /ended with status "invalid"/,
  );
  assert.equal(onChallengeCalled, false);

  const { directoryUrl: noCertUrlDir } = await startMockAcme(context, { omitCertificateUrl: true });
  const client2 = await createAcmeClient({ directoryUrl: noCertUrlDir, pollIntervalMs: 1 });
  const { url: acct2 } = await client2.createAccount({ accountKey });
  await assert.rejects(
    () =>
      client2.obtainCertificate({
        accountKey,
        accountUrl: acct2,
        domains: ["nocert.example"],
        onChallenge: () => {},
      }),
    /certificate URL/i,
  );

  const { directoryUrl: badPemDir } = await startMockAcme(context, {
    overrideCertificateBody: "<html>not a cert</html>",
    overrideCertificateContentType: "TEXT/HTML",
  });
  const client3 = await createAcmeClient({ directoryUrl: badPemDir, pollIntervalMs: 1 });
  const { url: acct3 } = await client3.createAccount({ accountKey });
  await assert.rejects(
    () =>
      client3.obtainCertificate({
        accountKey,
        accountUrl: acct3,
        domains: ["badpem.example"],
        onChallenge: () => {},
      }),
    /PEM certificate/i,
  );
});

test("badNonce retry uses freshest Replay-Nonce instead of burning stale pooled nonces", async (context) => {
  const { directoryUrl } = await startMockAcme(context, {
    injectBadNonceOn: ["/order/1"],
    invalidatePriorNoncesOnBadNonce: true,
  });
  let orderPollAttempts = 0;
  const countingFetch = (url, init) => {
    if (String(url).endsWith("/order/1")) orderPollAttempts += 1;
    return globalThis.fetch(url, init);
  };
  const client = await createAcmeClient({ directoryUrl, fetch: countingFetch, pollIntervalMs: 1 });
  const accountKey = generateAccountKey();
  const { url: accountUrl } = await client.createAccount({ accountKey });

  // Populate the nonce pool with 5 cached nonces via concurrent authz requests
  const { url: seedOrderUrl, order: seedOrder } = await client.createOrder({
    accountKey,
    accountUrl,
    domains: ["seed1.example", "seed2.example", "seed3.example", "seed4.example", "seed5.example"],
  });
  await client.getAuthorizations({ accountKey, accountUrl, order: seedOrder });

  // Now GET /order/1 triggers badNonce AND server invalidates all 5 prior pooled nonces.
  // With FIFO shift(), retries burn through 3 stale nonces and fail; with LIFO/flush, retry #1 succeeds!
  const fetched = await client.getOrder({
    accountKey,
    accountUrl,
    orderUrl: seedOrderUrl,
  });
  assert.equal(fetched.status, "pending");
  assert.equal(orderPollAttempts, 2);
});

test("covers createAccount/createOrder optional fields, pre-valid orders, missing challenge type, cleanup errors, invalid orders, and Retry-After fallbacks", async (context) => {
  const accountKey = generateAccountKey();

  // 1. Pre-valid order + pre-valid authz + onlyReturnExisting + notBefore/notAfter + revoke without reason
  const { directoryUrl: validDir, revocations } = await startMockAcme(context, {
    initialAuthzStatus: "valid",
    immediateValidOrder: true,
  });
  const dirObj = await (await globalThis.fetch(validDir)).json();
  const directClient = await createAcmeClient({ directory: dirObj, pollIntervalMs: 1 });
  const { url: accountUrl } = await directClient.createAccount({
    accountKey,
    onlyReturnExisting: true,
  });
  const { order: datedOrder } = await directClient.createOrder({
    accountKey,
    accountUrl,
    domains: ["dated.example"],
    notBefore: "2026-01-01T00:00:00Z",
    notAfter: "2026-06-01T00:00:00Z",
  });
  assert.equal(datedOrder.status, "valid");

  const preValidResult = await directClient.obtainCertificate({
    accountKey,
    accountUrl,
    domains: ["prevalid.example"],
  });
  assert.equal(preValidResult.order.status, "valid");

  const revokeNoReason = await directClient.revokeCertificate({
    accountKey,
    accountUrl,
    certificatePem: preValidResult.certificate,
  });
  assert.equal(revokeNoReason.status, 200);
  assert.equal(revocations[0].reason, undefined);

  // 2. Missing challengeType + cleanup throwing on failure + empty Retry-After + readyOrder without finalize
  const { directoryUrl: stdDir } = await startMockAcme(context, {
    pollsBeforeValid: 2,
    retryAfterHeader: "",
    omitFinalizeOnOrderPoll: true,
  });
  const stdClient = await createAcmeClient({ directoryUrl: stdDir, pollIntervalMs: 1 });
  const { url: stdAcct } = await stdClient.createAccount({ accountKey });
  await assert.rejects(
    () =>
      stdClient.obtainCertificate({
        accountKey,
        accountUrl: stdAcct,
        domains: ["noalpn.example"],
        challengeType: "tls-alpn-01",
      }),
    /No tls-alpn-01 challenge offered/,
  );

  await assert.rejects(
    () =>
      stdClient.obtainCertificate({
        accountKey,
        accountUrl: stdAcct,
        domains: ["cleanupboom.example"],
        onChallenge: () => Promise.reject(new Error("setup failed")),
        onChallengeCleanup: () => Promise.reject(new Error("cleanup also failed")),
      }),
    /setup failed/,
  );

  // Exercise empty Retry-After fallback (retryAfterHeader: undefined)
  const okWithEmptyRetryAfter = await stdClient.obtainCertificate({
    accountKey,
    accountUrl: stdAcct,
    domains: ["emptyretry.example"],
    onChallenge: () => {},
  });
  assert.equal(okWithEmptyRetryAfter.order.status, "valid");

  // 3. Unparseable Retry-After + order transitions to invalid during pollOrder
  const { directoryUrl: failOrderDir } = await startMockAcme(context, {
    pollsBeforeValid: 2,
    retryAfterHeader: "not-a-valid-date-or-number",
    failOrderOnPoll: true,
  });
  const failOrderClient = await createAcmeClient({ directoryUrl: failOrderDir, pollIntervalMs: 1 });
  const { url: failAcct } = await failOrderClient.createAccount({ accountKey });
  await assert.rejects(
    () =>
      failOrderClient.obtainCertificate({
        accountKey,
        accountUrl: failAcct,
        domains: ["orderfail.example"],
        onChallenge: () => {},
      }),
    /CA issuance failed/,
  );

  const { directoryUrl: failOrderNoDetailDir } = await startMockAcme(context, {
    failOrderOnPoll: true,
    failOrderWithoutDetail: true,
  });
  const failNoDetailClient = await createAcmeClient({ directoryUrl: failOrderNoDetailDir, pollIntervalMs: 1 });
  const { url: failAcct2 } = await failNoDetailClient.createAccount({ accountKey });
  await assert.rejects(
    () =>
      failNoDetailClient.obtainCertificate({
        accountKey,
        accountUrl: failAcct2,
        domains: ["orderfail2.example"],
        onChallenge: () => {},
      }),
    /ended with status "invalid"/,
  );

  // 4. Malformed Location header
  const { directoryUrl: badLocDir } = await startMockAcme(context, {
    overrideAccountLocation: "http://[::1",
  });
  const badLocClient = await createAcmeClient({ directoryUrl: badLocDir, pollIntervalMs: 1 });
  await assert.rejects(
    () => badLocClient.createAccount({ accountKey }),
    /Invalid Location header/,
  );
});
