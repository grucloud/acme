import assert from "node:assert/strict";
import { createPublicKey, verify } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { text } from "node:stream/consumers";
import { test } from "node:test";
import rubico from "rubico";
import callProp from "rubico/x/callProp.js";
import find from "rubico/x/find.js";
import identity from "rubico/x/identity.js";
import isFunction from "rubico/x/isFunction.js";
import prepend from "rubico/x/prepend.js";
import {
  createAcmeClient,
  dns01Value,
  generateAccountKey,
  generateDomainKey,
  keyAuthorization,
} from "../index.js";
import { closeHttpServer } from "./helpers.js";

const { all, and, assign, eq, every, filter, get, map, not, or, pipe, switchCase, tap } = rubico;

const HASH_BY_ALG = { ES384: "sha384", ES512: "sha512", RS256: "sha256" };

const startMockAcme = (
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
) => {
  const state = {
    nonceSeq: 0,
    activeNonces: new Set(),
    baseUrl: "",
    accountSeq: 0,
    orderSeq: 0,
    accounts: new Map(),
    orders: new Map(),
    authzs: new Map(),
    challenges: new Map(),
    certificates: new Map(),
    revocations: [],
    badNonceRemaining: [...injectBadNonceOn],
  };

  const nextNonce = () =>
    pipe((state.nonceSeq += 1), [String, prepend("nonce-"), tap((n) => state.activeNonces.add(n))]);

  const sendJson = (res) => ({ status, body, headers = {} }) =>
    pipe(res, [
      tap(callProp("writeHead", status, {
        "Content-Type": "application/json",
        "Replay-Nonce": nextNonce(),
        ...headers,
      })),
      tap(callProp("end", pipe(body, [switchCase([eq(identity, null), () => "", JSON.stringify])]))),
    ]);

  const pollHeaderValue = () =>
    pipe({ value: retryAfterHeader }, [
      switchCase([pipe([get("value"), isFunction]), ({ value }) => value(), get("value")]),
    ]);

  const pollHeadersOf = () =>
    pipe([
      pollHeaderValue,
      switchCase([eq(identity, ""), () => ({}), (value) => ({ "Retry-After": value })]),
    ])();

  const verifyRequestJws = ({ rawBody, expectedUrl }) =>
    pipe(rawBody, [
      JSON.parse,
      (jws) => ({
        jws,
        header: JSON.parse(Buffer.from(jws.protected, "base64url").toString("utf8")),
      }),
      tap(({ header }) => assert.equal(header.url, expectedUrl)),
      switchCase([
        ({ header }) => !state.activeNonces.delete(header.nonce),
        () => ({ badNonce: true }),
        pipe([
          assign({
            publicKey: ({ header }) =>
              header.kid
                ? state.accounts.get(header.kid).publicKey
                : createPublicKey({ key: header.jwk, format: "jwk" }),
          }),
          tap(({ jws, header, publicKey }) =>
            pipe(HASH_BY_ALG, [
              get(header.alg),
              tap((hash) => assert.ok(hash, `Unexpected JWS alg: ${header.alg}`)),
              (hash) =>
                verify(
                  hash,
                  Buffer.from(`${jws.protected}.${jws.payload}`),
                  { key: publicKey, dsaEncoding: header.alg.startsWith("ES") ? "ieee-p1363" : undefined },
                  Buffer.from(jws.signature, "base64url"),
                ),
              (valid) => assert.equal(valid, true),
            ]),
          ),
          ({ jws, header, publicKey }) => ({
            badNonce: false,
            header,
            publicKey,
            payload: pipe(jws.payload, [
              switchCase([
                eq(identity, ""),
                identity,
                pipe([(b64) => Buffer.from(b64, "base64url").toString("utf8"), JSON.parse]),
              ]),
            ]),
          }),
        ]),
      ]),
    ]);

  const handleAuthzPoll = ({ res, url }) =>
    pipe(url, [
      (u) => state.authzs.get(u),
      tap(
        switchCase([
          eq(get("authz.status"), "processing"),
          tap((entry) => {
            entry.polls += 1;
            switchCase([
              () => entry.polls >= pollsBeforeValid,
              () =>
                pipe(entry, [
                  switchCase([
                    eq(get("authz.identifier.value"), failChallengeFor),
                    () => {
                      entry.authz.status = "invalid";
                      entry.authz.challenges[0].status = "invalid";
                      entry.authz.challenges[0].error = {
                        type: "urn:ietf:params:acme:error:unauthorized",
                        detail: `Invalid response from ${failChallengeFor}`,
                      };
                    },
                    () => {
                      entry.authz.status = "valid";
                      entry.authz.challenges.forEach((c) => {
                        c.status = "valid";
                      });
                      const orderEntry = state.orders.get(entry.orderUrl);
                      const allValid = pipe(orderEntry?.order.authorizations ?? [], [
                        every(pipe([(aUrl) => state.authzs.get(aUrl), eq(get("authz.status"), "valid")])),
                      ]);
                      switchCase([
                        () => Boolean(orderEntry && !delayOrderReady && allValid),
                        () => {
                          orderEntry.order.status = "ready";
                        },
                        identity,
                      ])();
                    },
                  ]),
                ]),
              identity,
            ])();
          }),
          identity,
        ]),
      ),
      (entry) => sendJson(res)({ status: 200, body: entry.authz, headers: pollHeadersOf() }),
    ]);

  const handleOrderPoll = ({ res, url }) =>
    pipe(url, [
      (u) => state.orders.get(u),
      tap(
        switchCase([
          and([() => delayOrderReady, eq(get("order.status"), "pending")]),
          switchCase([
            pipe([
              get("order.authorizations"),
              every(pipe([(aUrl) => state.authzs.get(aUrl), eq(get("authz.status"), "valid")])),
            ]),
            (entry) => {
              entry.readyPolls += 1;
              switchCase([
                () => entry.readyPolls >= 2,
                () => {
                  entry.order.status = "ready";
                },
                identity,
              ])();
            },
            identity,
          ]),
          eq(get("order.status"), "processing"),
          (entry) => {
            entry.polls += 1;
            switchCase([
              () => failOrderOnPoll,
              () => {
                entry.order.status = "invalid";
                switchCase([
                  () => !failOrderWithoutDetail,
                  () => {
                    entry.order.error = {
                      type: "urn:ietf:params:acme:error:serverInternal",
                      detail: "CA issuance failed",
                    };
                  },
                  identity,
                ])();
              },
              () => {
                entry.order.status = "valid";
                switchCase([
                  () => !omitCertificateUrl,
                  () => {
                    entry.order.certificate = entry.certUrl;
                  },
                  identity,
                ])();
                state.certificates.set(
                  entry.certUrl,
                  overrideCertificateBody ??
                    `-----BEGIN CERTIFICATE-----\n${Buffer.from(
                      `cert-for-${entry.order.identifiers.map((i) => i.value).join(",")}`,
                    ).toString("base64")}\n-----END CERTIFICATE-----\n`,
                );
              },
            ])();
          },
          identity,
        ]),
      ),
      (entry) =>
        sendJson(res)({
          status: 200,
          body: omitFinalizeOnOrderPoll ? { ...entry.order, finalize: undefined } : entry.order,
          headers: pollHeadersOf(),
        }),
    ]);

  const handleVerifiedPost = ({ req, res, url, payload, publicKey }) =>
    switchCase([
      eq(() => req.url, "/new-account"),
      () =>
        pipe((state.accountSeq += 1), [
          String,
          prepend(`${state.baseUrl}/acct/`),
          (accountUrl) => ({
            accountUrl,
            account: { status: "valid", contact: payload.contact ?? [], orders: `${accountUrl}/orders` },
          }),
          tap(({ accountUrl, account }) => state.accounts.set(accountUrl, { account, publicKey })),
          ({ accountUrl, account }) =>
            sendJson(res)({
              status: 201,
              body: account,
              headers: omitLocationOn.includes("/new-account")
                ? {}
                : { Location: overrideAccountLocation ?? accountUrl },
            }),
        ]),
      eq(() => req.url, "/new-order"),
      () =>
        pipe((state.orderSeq += 1), [
          (id) => ({ id, orderUrl: `${state.baseUrl}/order/${id}` }),
          assign({
            authzUrls: ({ id, orderUrl }) =>
              pipe(
                payload.identifiers,
                [
                  map((identifier, idx) =>
                    pipe(overrideAuthzUrl ?? `${state.baseUrl}/authz/${id}-${idx}`, [
                      (authzUrl) => ({
                        authzUrl,
                        token: injectChallengeToken ?? `tok-${id}-${idx}`,
                        httpChallengeUrl: `${authzUrl}/http`,
                        dnsChallengeUrl: `${authzUrl}/dns`,
                      }),
                      assign({
                        authz: ({ token, httpChallengeUrl, dnsChallengeUrl }) => ({
                          status: initialAuthzStatus ?? "pending",
                          identifier,
                          challenges: [
                            { type: "http-01", url: httpChallengeUrl, status: initialAuthzStatus ?? "pending", token },
                            { type: "dns-01", url: dnsChallengeUrl, status: initialAuthzStatus ?? "pending", token },
                          ],
                        }),
                      }),
                      tap(({ authzUrl, authz, httpChallengeUrl, dnsChallengeUrl }) => {
                        state.authzs.set(authzUrl, { authz, polls: 0, orderUrl });
                        state.challenges.set(httpChallengeUrl, authzUrl);
                        state.challenges.set(dnsChallengeUrl, authzUrl);
                      }),
                      get("authzUrl"),
                    ]),
                  ),
                ],
              ),
          }),
          assign({
            order: ({ id, orderUrl, authzUrls }) => ({
              status: immediateValidOrder ? "valid" : "pending",
              identifiers: payload.identifiers,
              authorizations: authzUrls,
              finalize: overrideFinalizeUrl ?? `${orderUrl}/finalize`,
              ...(immediateValidOrder ? { certificate: `${state.baseUrl}/cert/${id}` } : {}),
            }),
          }),
          tap(({ id }) =>
            switchCase([
              () => immediateValidOrder,
              () =>
                state.certificates.set(
                  `${state.baseUrl}/cert/${id}`,
                  `-----BEGIN CERTIFICATE-----\n${Buffer.from("pre-valid-cert").toString("base64")}\n-----END CERTIFICATE-----\n`,
                ),
              identity,
            ])(),
          ),
          tap(({ id, orderUrl, order }) =>
            state.orders.set(orderUrl, {
              order,
              polls: 0,
              readyPolls: 0,
              finalized: false,
              certUrl: `${state.baseUrl}/cert/${id}`,
            }),
          ),
          ({ orderUrl, order }) =>
            sendJson(res)({
              status: 201,
              body: order,
              headers: omitLocationOn.includes("/new-order")
                ? {}
                : { Location: overrideOrderLocation ?? orderUrl },
            }),
        ]),
      () => state.authzs.has(url),
      () => handleAuthzPoll({ res, url }),
      () => state.challenges.has(url),
      () =>
        pipe(url, [
          (u) => state.challenges.get(u),
          (authzUrl) => state.authzs.get(authzUrl),
          (entry) => {
            entry.authz.status = "processing";
            const challenge = pipe(entry.authz.challenges, [find(eq(get("url"), url))]);
            challenge.status = "processing";
            return sendJson(res)({ status: 200, body: challenge });
          },
        ]),
      () => url.endsWith("/finalize"),
      () =>
        pipe(url, [
          callProp("slice", 0, -"/finalize".length),
          (orderUrl) => state.orders.get(orderUrl),
          switchCase([
            not(eq(get("order.status"), "ready")),
            () =>
              sendJson(res)({
                status: 403,
                body: {
                  type: "urn:ietf:params:acme:error:orderNotReady",
                  detail: 'Order\'s status is not "ready"',
                },
              }),
            (entry) => {
              assert.ok(payload.csr.length > 20);
              entry.finalized = true;
              entry.order.status = "processing";
              return sendJson(res)({ status: 200, body: entry.order });
            },
          ]),
        ]),
      () => state.orders.has(url),
      () => handleOrderPoll({ res, url }),
      () => state.certificates.has(url),
      () =>
        pipe(res, [
          tap(callProp("writeHead", 200, {
            "Content-Type": overrideCertificateContentType ?? "application/pem-certificate-chain",
            "Replay-Nonce": nextNonce(),
          })),
          tap(callProp("end", state.certificates.get(url))),
        ]),
      eq(() => req.url, "/revoke-cert"),
      () => {
        state.revocations.push(payload);
        return sendJson(res)({ status: 200, body: null });
      },
      () =>
        sendJson(res)({
          status: 404,
          body: { type: "urn:ietf:params:acme:error:malformed", detail: `Unknown endpoint ${req.url}` },
        }),
    ])();

  const handlePost = ({ req, res, url }) =>
    pipe(req, [
      text,
      (rawBody) => verifyRequestJws({ rawBody, expectedUrl: url }),
      switchCase([
        (verified) => verified.badNonce || state.badNonceRemaining.includes(req.url),
        () => {
          pipe(req.url, [
            (u) => state.badNonceRemaining.indexOf(u),
            switchCase([
              not(eq(identity, -1)),
              (idx) => state.badNonceRemaining.splice(idx, 1),
              identity,
            ]),
          ]);
          switchCase([() => invalidatePriorNoncesOnBadNonce, () => state.activeNonces.clear(), identity])();
          return sendJson(res)({
            status: 400,
            body: { type: "urn:ietf:params:acme:error:badNonce", detail: "JWS has an invalid anti-replay nonce" },
          });
        },
        ({ payload, publicKey }) => handleVerifiedPost({ req, res, url, payload, publicKey }),
      ]),
    ]);

  return pipe(
    createServer((req, res) =>
      pipe(
        { req, res, url: `${state.baseUrl}${req.url}` },
        [
          switchCase([
            () => stallOn.includes(req.url),
            () =>
              setTimeout(() => {
                switchCase([
                  () => !res.writableEnded,
                  () => sendJson(res)({ status: 200, body: { status: "valid" }, headers: { Location: `${state.baseUrl}/acct/stalled` } }),
                  identity,
                ])();
              }, 200).unref(),
            () => redirectOn.includes(req.url),
            () =>
              pipe(res, [
                tap(callProp("writeHead", 302, { Location: `${state.baseUrl}/redirected` })),
                tap(callProp("end", "")),
              ]),
            () => Boolean(errorResponseOn[req.url]),
            () =>
              pipe(errorResponseOn[req.url], [
                (custom) =>
                  pipe(res, [
                    tap(callProp("writeHead", custom.status, {
                      "Content-Type": custom.contentType ?? "text/plain",
                      "Replay-Nonce": nextNonce(),
                    })),
                    tap(callProp("end", custom.body)),
                  ]),
              ]),
            and([eq(get("req.method"), "GET"), eq(get("req.url"), "/directory")]),
            () =>
              pipe(res, [
                tap(callProp("writeHead", 200, { "Content-Type": "application/json" })),
                tap(callProp("end", JSON.stringify({
                  newNonce: `${state.baseUrl}/new-nonce`,
                  newAccount: `${state.baseUrl}/new-account`,
                  newOrder: `${state.baseUrl}/new-order`,
                  revokeCert: `${state.baseUrl}/revoke-cert`,
                  ...overrideDirectory,
                }))),
              ]),
            and([eq(get("req.method"), "HEAD"), eq(get("req.url"), "/new-nonce")]),
            () =>
              pipe(res, [
                tap(callProp("writeHead", 200, {
                  "Replay-Nonce": injectReplayNonce ?? nextNonce(),
                  "Cache-Control": "no-store",
                })),
                tap(callProp("end", "")),
              ]),
            handlePost,
          ]),
        ],
      ),
    ),
    [
      tap((server) => server.listen(0, "127.0.0.1")),
      tap((server) => once(server, "listening")),
      tap((server) => context.after(closeHttpServer(server))),
      tap((server) => {
        state.baseUrl = `http://127.0.0.1:${server.address().port}`;
      }),
      () => ({ directoryUrl: `${state.baseUrl}/directory`, revocations: state.revocations, baseUrl: state.baseUrl }),
    ],
  );
};

const setupClient = (mockOpts = {}, clientOpts = {}) => (context) =>
  pipe(context, [
    (ctx) => startMockAcme(ctx, mockOpts),
    assign({
      client: ({ directoryUrl }) => createAcmeClient({ directoryUrl, pollIntervalMs: 1, ...clientOpts }),
      accountKey: generateAccountKey,
    }),
  ]);

const setupAccount = (mockOpts = {}, clientOpts = {}, accountOpts = {}) => (context) =>
  pipe(context, [
    setupClient(mockOpts, clientOpts),
    assign({
      acct: ({ client, accountKey }) => client.createAccount({ accountKey, ...accountOpts }),
    }),
  ]);

test("obtainCertificate completes full http-01 flow for multiple domains", (context) =>
  pipe(context, [
    setupClient(),
    assign({
      domainKey: () => generateDomainKey(),
      presented: () => [],
      cleaned: () => [],
    }),
    tap(({ client }) => {
      assert.ok(client.directory.newNonce);
      assert.ok(client.directory.newAccount);
      assert.ok(client.directory.newOrder);
      assert.ok(client.directory.revokeCert);
      assert.equal(client.getDirectory(), client.directory);
    }),
    assign({
      acct: ({ client, accountKey }) =>
        client.createAccount({ accountKey, contact: ["mailto:ops@example.com"] }),
    }),
    tap(({ acct }) => assert.equal(acct.account.status, "valid")),
    assign({
      result: ({ client, accountKey, acct, domainKey, presented, cleaned }) =>
        client.obtainCertificate({
          accountKey,
          accountUrl: acct.url,
          domains: ["example.com", "www.example.com"],
          domainKey,
          challengeType: "http-01",
          onChallenge: (info) => presented.push(info),
          onChallengeCleanup: (info) => cleaned.push(info.domain),
        }),
    }),
    tap(({ presented, cleaned, accountKey, result, domainKey }) => {
      assert.equal(presented.length, 2);
      assert.deepEqual(presented.map((p) => p.domain), ["example.com", "www.example.com"]);
      presented.forEach((item) =>
        assert.equal(item.keyAuthorization, keyAuthorization({ token: item.token, accountKey })),
      );
      assert.deepEqual(cleaned, ["example.com", "www.example.com"]);
      assert.equal(result.order.status, "valid");
      assert.match(result.certificate, /^-----BEGIN CERTIFICATE-----/);
      assert.equal(result.domainKey, domainKey);
    }),
  ]),
);

test("obtainCertificate completes dns-01 challenge flow and generates a key when omitted", (context) =>
  pipe(context, [
    setupAccount(),
    assign({ dnsRecords: () => [] }),
    assign({
      result: ({ client, accountKey, acct, dnsRecords }) =>
        client.obtainCertificate({
          accountKey,
          accountUrl: acct.url,
          domains: ["tadispo.example"],
          challengeType: "dns-01",
          onChallenge: ({ domain, token, dns01 }) =>
            dnsRecords.push({ domain, dns01, expected: dns01Value({ token, accountKey }) }),
        }),
    }),
    tap(({ dnsRecords, result }) => {
      assert.equal(dnsRecords.length, 1);
      assert.equal(dnsRecords[0].dns01, dnsRecords[0].expected);
      assert.ok(result.domainKey.privateKey);
      assert.equal(result.order.status, "valid");
    }),
  ]),
);

test("client automatically retries once on badNonce", (context) =>
  pipe(context, [
    setupAccount({ injectBadNonceOn: ["/new-order"] }),
    ({ client, accountKey, acct }) =>
      client.createOrder({ accountKey, accountUrl: acct.url, domains: ["retry.example"] }),
    tap(({ order }) => assert.equal(order.status, "pending")),
  ]),
);

test("obtainCertificate cleans up challenges and rejects when authorization fails", (context) =>
  pipe(context, [
    setupAccount({ failChallengeFor: "bad.example" }),
    assign({ cleaned: () => [] }),
    tap(({ client, accountKey, acct, cleaned }) =>
      assert.rejects(
        () =>
          client.obtainCertificate({
            accountKey,
            accountUrl: acct.url,
            domains: ["bad.example"],
            onChallengeCleanup: pipe([get("domain"), (d) => cleaned.push(d)]),
          }),
        /Invalid response from bad\.example/,
      ),
    ),
    tap(({ cleaned }) => assert.deepEqual(cleaned, ["bad.example"])),
  ]),
);

test("revokeCertificate sends leaf DER base64url to revokeCert endpoint", (context) =>
  pipe(context, [
    setupAccount(),
    assign({ leafBytes: () => Buffer.from("sample-leaf-der") }),
    assign({
      response: ({ client, accountKey, acct, leafBytes }) =>
        client.revokeCertificate({
          accountKey,
          accountUrl: acct.url,
          certificatePem: `-----BEGIN CERTIFICATE-----\n${leafBytes.toString("base64")}\n-----END CERTIFICATE-----\n`,
          reason: 4,
        }),
    }),
    tap(({ response, revocations, leafBytes }) => {
      assert.equal(response.status, 200);
      assert.deepEqual(revocations, [{ certificate: leafBytes.toString("base64url"), reason: 4 }]);
    }),
  ]),
);

test("rejects non-loopback http directory URLs unless allowInsecureHttp is enabled", () =>
  assert.rejects(
    () =>
      createAcmeClient({
        directoryUrl: "http://acme.example/directory",
        fetch: () => Promise.reject(new Error("should not be called")),
      }),
    /https|insecure/i,
  ),
);

test("rejects cross-origin server URLs (SSRF protection) and disables HTTP redirects", (context) =>
  pipe([
    () =>
      pipe(context, [
        setupAccount({ overrideDirectory: { newOrder: "http://169.254.169.254/latest/meta-data" } }),
        ({ client, accountKey, acct }) =>
          assert.rejects(
            () => client.createOrder({ accountKey, accountUrl: acct.url, domains: ["ssrf.example"] }),
            /origin/i,
          ),
      ]),
    () =>
      pipe(context, [
        setupAccount({ overrideAuthzUrl: "http://169.254.169.254/latest/meta-data" }),
        assign({
          orderRes: ({ client, accountKey, acct }) =>
            client.createOrder({ accountKey, accountUrl: acct.url, domains: ["ssrf2.example"] }),
        }),
        ({ client, accountKey, acct, orderRes }) =>
          assert.rejects(
            () => client.getAuthorizations({ accountKey, accountUrl: acct.url, order: orderRes.order }),
            /origin/i,
          ),
      ]),
    () =>
      pipe([], [
        (fetchCalls) =>
          pipe(context, [
            setupAccount(
              { redirectOn: ["/new-order"] },
              {
                fetch: (url, init) => {
                  fetchCalls.push(init);
                  return globalThis.fetch(url, init);
                },
              },
            ),
            tap(({ client, accountKey, acct }) =>
              assert.rejects(() => client.createOrder({ accountKey, accountUrl: acct.url, domains: ["redir.example"] })),
            ),
            tap(() => assert.ok(pipe(fetchCalls, [every(eq(get("redirect"), "error"))]))),
          ]),
      ]),
  ])(),
);

test("clamps excessive Retry-After delays to maxRetryDelayMs and times out stalled requests", (context) =>
  pipe([
    () =>
      pipe(context, [
        setupAccount({ retryAfterHeader: "1", pollsBeforeValid: 2 }, { maxRetryDelayMs: 5 }),
        assign({ start: () => Date.now() }),
        assign({
          result: ({ client, accountKey, acct }) =>
            client.obtainCertificate({
              accountKey,
              accountUrl: acct.url,
              domains: ["capped.example"],
              onChallenge: () => {},
            }),
        }),
        tap(({ result, start }) => {
          assert.equal(result.order.status, "valid");
          assert.ok(Date.now() - start < 500);
        }),
      ]),
    () =>
      pipe(context, [
        setupClient({ stallOn: ["/new-account"] }, { timeoutMs: 25 }),
        ({ client, accountKey }) =>
          assert.rejects(
            () => client.createAccount({ accountKey }),
            or([eq(get("name"), "TimeoutError"), (err) => /timeout|aborted/i.test(err.message)]),
          ),
      ]),
  ])(),
);

test("rejects invalid challenge tokens from ACME server before invoking onChallenge", (context) =>
  pipe(context, [
    setupAccount({ injectChallengeToken: "../../evil" }),
    assign({ runtime: () => ({ called: false }) }),
    tap(({ client, accountKey, acct, runtime }) =>
      assert.rejects(
        () =>
          client.obtainCertificate({
            accountKey,
            accountUrl: acct.url,
            domains: ["evil.example"],
            onChallenge: () => {
              runtime.called = true;
            },
          }),
        /token/i,
      ),
    ),
    tap(({ runtime }) => assert.equal(runtime.called, false)),
  ]),
);

test("handles concurrent getAuthorizations requests without nonce collisions", (context) =>
  pipe(context, [
    setupAccount({ injectBadNonceOn: ["/authz/1-0", "/authz/1-0", "/authz/1-1"] }),
    assign({
      orderRes: ({ client, accountKey, acct }) =>
        client.createOrder({
          accountKey,
          accountUrl: acct.url,
          domains: ["a.example", "b.example", "c.example", "d.example"],
        }),
    }),
    assign({
      authzs: ({ client, accountKey, acct, orderRes }) =>
        client.getAuthorizations({ accountKey, accountUrl: acct.url, order: orderRes.order }),
    }),
    tap(({ authzs }) => assert.equal(authzs.length, 4)),
  ]),
);

test("preserves plain-text HTTP error bodies without corrupting Error properties", (context) =>
  pipe(context, [
    setupAccount({
      errorResponseOn: { "/new-order": { status: 502, contentType: "text/plain", body: "Bad Gateway" } },
    }),
    ({ client, accountKey, acct }) =>
      assert.rejects(
        () => client.createOrder({ accountKey, accountUrl: acct.url, domains: ["err.example"] }),
        (err) => {
          assert.equal(err.status, 502);
          assert.equal(err.message, "Bad Gateway");
          assert.equal(err.detail, "Bad Gateway");
          assert.equal(err["0"], undefined);
          return true;
        },
      ),
  ]),
);

test("rejects missing Location headers and missing accountUrl on kid endpoints", (context) =>
  pipe([
    () =>
      pipe(context, [
        setupClient({ omitLocationOn: ["/new-account"] }),
        ({ client, accountKey }) => assert.rejects(() => client.createAccount({ accountKey }), /Location/i),
      ]),
    () =>
      pipe(context, [
        setupAccount({ omitLocationOn: ["/new-order"] }),
        tap(({ client, accountKey, acct }) =>
          assert.rejects(
            () => client.createOrder({ accountKey, accountUrl: acct.url, domains: ["noloc.example"] }),
            /Location/i,
          ),
        ),
        ({ client, accountKey }) =>
          assert.rejects(() => client.createOrder({ accountKey, domains: ["nokid.example"] }), /accountUrl/i),
      ]),
  ])(),
);

test("waits for order status ready before calling finalize in obtainCertificate", (context) =>
  pipe(context, [
    setupAccount({ delayOrderReady: true }),
    ({ client, accountKey, acct }) =>
      client.obtainCertificate({
        accountKey,
        accountUrl: acct.url,
        domains: ["ready.example"],
        onChallenge: () => {},
      }),
    tap((result) => assert.equal(result.order.status, "valid")),
  ]),
);

test("supports HTTP-date format in Retry-After header", (context) =>
  pipe(context, [
    setupAccount(
      { pollsBeforeValid: 2, retryAfterHeader: () => new Date(Date.now() + 20).toUTCString() },
      { pollIntervalMs: 800, maxRetryDelayMs: 200 },
    ),
    assign({ start: () => Date.now() }),
    assign({
      result: ({ client, accountKey, acct }) =>
        client.obtainCertificate({
          accountKey,
          accountUrl: acct.url,
          domains: ["httpdate.example"],
          onChallenge: () => {},
        }),
    }),
    tap(({ result, start }) => {
      assert.equal(result.order.status, "valid");
      assert.ok(Date.now() - start < 500);
    }),
  ]),
);

test("rejects directory without valid newNonce origin and URLs with embedded credentials", () =>
  pipe(
    { mockFetch: () => Promise.reject(new Error("fetch should not be called")) },
    [
      tap(({ mockFetch }) =>
        assert.rejects(
          () =>
            createAcmeClient({
              directory: { newAccount: "http://127.0.0.1:9999/new-account" },
              fetch: mockFetch,
            }),
          /directory|origin|newNonce/i,
        ),
      ),
      ({ mockFetch }) =>
        assert.rejects(
          () =>
            createAcmeClient({
              directoryUrl: "https://user:secret@acme.example/directory",
              fetch: mockFetch,
            }),
          /credentials/i,
        ),
    ],
  ),
);

test("enforces maxResponseBytes limit and rejects malformed Replay-Nonce headers", (context) =>
  pipe([
    () =>
      pipe(
        startMockAcme(context, {
          errorResponseOn: {
            "/directory": { status: 200, contentType: "application/json", body: JSON.stringify({ pad: "x".repeat(512) }) },
          },
        }),
        [
          ({ directoryUrl }) =>
            assert.rejects(
              () => createAcmeClient({ directoryUrl, maxResponseBytes: 64 }),
              /exceeds|too large|size/i,
            ),
        ],
      ),
    () =>
      pipe(context, [
        setupClient({ injectReplayNonce: "bad nonce with spaces!" }),
        ({ client, accountKey }) => assert.rejects(() => client.createAccount({ accountKey }), /nonce/i),
      ]),
  ])(),
);

test("validates cross-origin Location headers and resolves relative Location paths", (context) =>
  pipe([
    () =>
      pipe(context, [
        setupClient({ overrideAccountLocation: "https://evil.example/acct/1" }),
        ({ client, accountKey }) => assert.rejects(() => client.createAccount({ accountKey }), /origin/i),
      ]),
    () =>
      pipe(context, [
        setupAccount({ overrideAccountLocation: "/acct/1", overrideOrderLocation: "/order/1" }),
        tap(({ acct, baseUrl }) => assert.equal(acct.url, `${baseUrl}/acct/1`)),
        assign({
          orderRes: ({ client, accountKey, acct }) =>
            client.createOrder({ accountKey, accountUrl: acct.url, domains: ["relative.example"] }),
        }),
        tap(({ orderRes, baseUrl }) => assert.equal(orderRes.url, `${baseUrl}/order/1`)),
      ]),
  ])(),
);

test("createOrder normalizes Unicode and uppercase domains to deduplicated Punycode identifiers", (context) =>
  pipe(context, [
    setupAccount(),
    ({ client, accountKey, acct }) =>
      client.createOrder({
        accountKey,
        accountUrl: acct.url,
        domains: ["BÜCHER.EXAMPLE", "bücher.example"],
      }),
    tap(({ order }) => assert.deepEqual(order.identifiers, [{ type: "dns", value: "xn--bcher-kva.example" }])),
  ]),
);

test("revokeCertificate rejects asynchronously on bad PEM/reason and supports domainKey JWK revocation", (context) =>
  pipe(context, [
    setupAccount(),
    tap(({ client, accountKey, acct }) =>
      pipe(
        {
          badCall: client.revokeCertificate({ accountKey, accountUrl: acct.url, certificatePem: "not-a-pem" }),
        },
        [
          tap(({ badCall }) => assert.equal(badCall instanceof Promise, true)),
          ({ badCall }) => assert.rejects(() => badCall, /Invalid PEM/),
        ],
      ),
    ),
    assign({
      leafBytes: () => Buffer.from("domain-key-revocation-der"),
      domainKey: () => generateDomainKey(),
    }),
    assign({
      pem: ({ leafBytes }) =>
        `-----BEGIN CERTIFICATE-----\n${leafBytes.toString("base64")}\n-----END CERTIFICATE-----\n`,
    }),
    tap(({ client, accountKey, acct, pem }) =>
      assert.rejects(
        () => client.revokeCertificate({ accountKey, accountUrl: acct.url, certificatePem: pem, reason: 7 }),
        /reason/i,
      ),
    ),
    assign({
      res: ({ client, domainKey, pem }) =>
        client.revokeCertificate({ accountKey: domainKey, certificatePem: pem, reason: 1 }),
    }),
    tap(({ res, revocations, leafBytes }) => {
      assert.equal(res.status, 200);
      assert.deepEqual(revocations, [{ certificate: leafBytes.toString("base64url"), reason: 1 }]);
    }),
  ]),
);

test("runs onChallengeCleanup when onChallenge throws and guards maxPollAttempts <= 0", (context) =>
  pipe(context, [
    setupAccount({ pollsBeforeValid: 3 }),
    assign({ cleaned: () => [], runtime: () => ({ postCount: 0 }) }),
    tap(({ client, accountKey, acct, cleaned }) =>
      assert.rejects(
        () =>
          client.obtainCertificate({
            accountKey,
            accountUrl: acct.url,
            domains: ["hookfail.example"],
            onChallenge: () => Promise.reject(new Error("DNS provider API failed")),
            onChallengeCleanup: pipe([get("domain"), (d) => cleaned.push(d)]),
          }),
        /DNS provider API failed/,
      ),
    ),
    tap(({ cleaned }) => assert.deepEqual(cleaned, ["hookfail.example"])),
    assign({
      zeroPollClient: ({ directoryUrl, runtime }) =>
        createAcmeClient({
          directoryUrl,
          fetch: (url, init) =>
            switchCase([
              () => (runtime.postCount += 1) > 12,
              () => Promise.reject(new Error("infinite poll recursion")),
              () => globalThis.fetch(url, init),
            ])(),
          pollIntervalMs: 1,
          maxPollAttempts: 0,
        }),
    }),
    ({ zeroPollClient, accountKey, acct }) =>
      assert.rejects(
        () =>
          zeroPollClient.obtainCertificate({
            accountKey,
            accountUrl: acct.url,
            domains: ["zeropoll.example"],
            onChallenge: () => {},
          }),
        /timed out/i,
      ),
  ]),
);

test("cancels oversized response stream and rejects JSON array directory/error responses cleanly", (context) =>
  pipe({ streamCancelled: false }, [
    tap((state) =>
      assert.rejects(
        () =>
          createAcmeClient({
            directoryUrl: "https://acme.example/directory",
            fetch: () =>
              Promise.resolve(
                new Response(
                  new ReadableStream({
                    pull: (controller) => controller.enqueue(new Uint8Array(128).fill(65)),
                    cancel: () => {
                      state.streamCancelled = true;
                    },
                  }),
                  { status: 200, headers: { "Content-Type": "application/json" } },
                ),
              ),
            maxResponseBytes: 64,
          }),
        /exceeds/i,
      ),
    ),
    tap((state) => assert.equal(state.streamCancelled, true)),
    tap(() =>
      assert.rejects(
        () =>
          createAcmeClient({
            directoryUrl: "https://acme.example/directory",
            fetch: () =>
              Promise.resolve(
                new Response(JSON.stringify(["not", "a", "directory"]), {
                  status: 200,
                  headers: { "Content-Type": "application/json" },
                }),
              ),
          }),
        /directory|JSON object/i,
      ),
    ),
    () =>
      pipe(context, [
        setupAccount({
          errorResponseOn: {
            "/new-order": { status: 400, contentType: "application/json", body: JSON.stringify(["array-err"]) },
          },
        }),
        ({ client, accountKey, acct }) =>
          assert.rejects(
            () => client.createOrder({ accountKey, accountUrl: acct.url, domains: ["arrerr.example"] }),
            (err) => {
              assert.equal(err.status, 400);
              assert.equal(err["0"], undefined);
              return true;
            },
          ),
      ]),
  ]),
);

test("validates accountUrl origin on signedPost (prevents cross-origin kid injection)", (context) =>
  pipe(context, [
    setupClient(),
    ({ client, accountKey }) =>
      assert.rejects(
        () =>
          client.createOrder({
            accountKey,
            accountUrl: "https://evil.example/acct/1",
            domains: ["kid-ssrf.example"],
          }),
        /origin/i,
      ),
  ]),
);

test("fails fast on terminal authorizations before onChallenge and validates downloaded PEM & certificate URL", (context) =>
  pipe([
    () =>
      pipe(context, [
        setupAccount({ initialAuthzStatus: "invalid" }),
        assign({ runtime: () => ({ called: false }) }),
        tap(({ client, accountKey, acct, runtime }) =>
          assert.rejects(
            () =>
              client.obtainCertificate({
                accountKey,
                accountUrl: acct.url,
                domains: ["already-invalid.example"],
                onChallenge: () => {
                  runtime.called = true;
                },
              }),
            /ended with status "invalid"/,
          ),
        ),
        tap(({ runtime }) => assert.equal(runtime.called, false)),
      ]),
    () =>
      pipe(context, [
        setupAccount({ omitCertificateUrl: true }),
        ({ client, accountKey, acct }) =>
          assert.rejects(
            () =>
              client.obtainCertificate({
                accountKey,
                accountUrl: acct.url,
                domains: ["nocert.example"],
                onChallenge: () => {},
              }),
            /certificate URL/i,
          ),
      ]),
    () =>
      pipe(context, [
        setupAccount({
          overrideCertificateBody: "<html>not a cert</html>",
          overrideCertificateContentType: "TEXT/HTML",
        }),
        ({ client, accountKey, acct }) =>
          assert.rejects(
            () =>
              client.obtainCertificate({
                accountKey,
                accountUrl: acct.url,
                domains: ["badpem.example"],
                onChallenge: () => {},
              }),
            /PEM certificate/i,
          ),
      ]),
  ])(),
);

test("badNonce retry uses freshest Replay-Nonce instead of burning stale pooled nonces", (context) =>
  pipe({ runtime: { orderPollAttempts: 0 } }, [
    assign({
      ctx: ({ runtime }) =>
        pipe(context, [
          setupAccount(
            { injectBadNonceOn: ["/order/1"], invalidatePriorNoncesOnBadNonce: true },
            {
              fetch: (url, init) => {
                switchCase([
                  () => String(url).endsWith("/order/1"),
                  () => {
                    runtime.orderPollAttempts += 1;
                  },
                  identity,
                ])();
                return globalThis.fetch(url, init);
              },
            },
          ),
        ]),
    }),
    assign({
      seed: ({ ctx }) =>
        ctx.client.createOrder({
          accountKey: ctx.accountKey,
          accountUrl: ctx.acct.url,
          domains: ["seed1.example", "seed2.example", "seed3.example", "seed4.example", "seed5.example"],
        }),
    }),
    tap(({ ctx, seed }) =>
      ctx.client.getAuthorizations({ accountKey: ctx.accountKey, accountUrl: ctx.acct.url, order: seed.order }),
    ),
    assign({
      fetched: ({ ctx, seed }) =>
        ctx.client.getOrder({
          accountKey: ctx.accountKey,
          accountUrl: ctx.acct.url,
          orderUrl: seed.url,
        }),
    }),
    tap(({ fetched, runtime }) => {
      assert.equal(fetched.status, "pending");
      assert.equal(runtime.orderPollAttempts, 2);
    }),
  ]),
);

test("covers createAccount/createOrder optional fields, pre-valid orders, missing challenge type, cleanup errors, invalid orders, and Retry-After fallbacks", (context) =>
  pipe([
    generateAccountKey,
    (accountKey) => ({ accountKey }),
    tap(({ accountKey }) =>
      pipe(
        context,
        [
          (ctx) => startMockAcme(ctx, { initialAuthzStatus: "valid", immediateValidOrder: true }),
          assign({
            dirObj: pipe([get("directoryUrl"), (u) => globalThis.fetch(u), callProp("json")]),
          }),
          assign({
            directClient: ({ dirObj }) => createAcmeClient({ directory: dirObj, pollIntervalMs: 1 }),
          }),
          assign({
            acct: ({ directClient }) => directClient.createAccount({ accountKey, onlyReturnExisting: true }),
          }),
          assign({
            dated: ({ directClient, acct }) =>
              directClient.createOrder({
                accountKey,
                accountUrl: acct.url,
                domains: ["dated.example"],
                notBefore: "2026-01-01T00:00:00Z",
                notAfter: "2026-06-01T00:00:00Z",
              }),
          }),
          tap(({ dated }) => assert.equal(dated.order.status, "valid")),
          assign({
            preValidResult: ({ directClient, acct }) =>
              directClient.obtainCertificate({
                accountKey,
                accountUrl: acct.url,
                domains: ["prevalid.example"],
              }),
          }),
          tap(({ preValidResult }) => assert.equal(preValidResult.order.status, "valid")),
          assign({
            revokeNoReason: ({ directClient, acct, preValidResult }) =>
              directClient.revokeCertificate({
                accountKey,
                accountUrl: acct.url,
                certificatePem: preValidResult.certificate,
              }),
          }),
          tap(({ revokeNoReason, revocations }) => {
            assert.equal(revokeNoReason.status, 200);
            assert.equal(revocations[0].reason, undefined);
          }),
        ],
      ),
    ),
    tap(() =>
      pipe(context, [
        setupAccount({ pollsBeforeValid: 2, retryAfterHeader: "", omitFinalizeOnOrderPoll: true }),
        tap(({ client, accountKey, acct }) =>
          assert.rejects(
            () =>
              client.obtainCertificate({
                accountKey,
                accountUrl: acct.url,
                domains: ["noalpn.example"],
                challengeType: "tls-alpn-01",
              }),
            /No tls-alpn-01 challenge offered/,
          ),
        ),
        tap(({ client, accountKey, acct }) =>
          assert.rejects(
            () =>
              client.obtainCertificate({
                accountKey,
                accountUrl: acct.url,
                domains: ["cleanupboom.example"],
                onChallenge: () => Promise.reject(new Error("setup failed")),
                onChallengeCleanup: () => Promise.reject(new Error("cleanup also failed")),
              }),
            /setup failed/,
          ),
        ),
        assign({
          okWithEmptyRetryAfter: ({ client, accountKey, acct }) =>
            client.obtainCertificate({
              accountKey,
              accountUrl: acct.url,
              domains: ["emptyretry.example"],
              onChallenge: () => {},
            }),
        }),
        tap(({ okWithEmptyRetryAfter }) => assert.equal(okWithEmptyRetryAfter.order.status, "valid")),
      ]),
    ),
    tap(() =>
      pipe(context, [
        setupAccount({
          pollsBeforeValid: 2,
          retryAfterHeader: "not-a-valid-date-or-number",
          failOrderOnPoll: true,
        }),
        ({ client, accountKey, acct }) =>
          assert.rejects(
            () =>
              client.obtainCertificate({
                accountKey,
                accountUrl: acct.url,
                domains: ["orderfail.example"],
                onChallenge: () => {},
              }),
            /CA issuance failed/,
          ),
      ]),
    ),
    tap(() =>
      pipe(context, [
        setupAccount({ failOrderOnPoll: true, failOrderWithoutDetail: true }),
        ({ client, accountKey, acct }) =>
          assert.rejects(
            () =>
              client.obtainCertificate({
                accountKey,
                accountUrl: acct.url,
                domains: ["orderfail2.example"],
                onChallenge: () => {},
              }),
            /ended with status "invalid"/,
          ),
      ]),
    ),
    () =>
      pipe(context, [
        setupClient({ overrideAccountLocation: "http://[::1" }),
        ({ client, accountKey }) => assert.rejects(() => client.createAccount({ accountKey }), /Invalid Location header/),
      ]),
  ])(),
);
