import assert from "node:assert/strict";
import { createPublicKey, verify } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { text } from "node:stream/consumers";
import { test } from "node:test";
import {
  all,
  and,
  append,
  assign,
  callProp,
  eq,
  every,
  find,
  first,
  forEach,
  get,
  gt,
  gte,
  identity,
  isFunction,
  lt,
  map,
  not,
  objOf,
  or,
  pipe,
  pluck,
  prepend,
  switchCase,
  tap,
  unless,
  when,
} from "riocuru";
import {
  createAcmeClient,
  dns01Value,
  generateAccountKey,
  generateDomainKey,
  keyAuthorization,
} from "../index.js";
import {
  closeHttpServer,
  createNextNonce,
  createSendJson,
  orderPathFromFinalize,
  sendCertificate,
  sendDirectory,
  sendNonce,
  sendWithNonce,
} from "./helpers.js";

const assertEqual = (expected) => (actual) => assert.equal(actual, expected);
const waitFor = (event) => (emitter) => once(emitter, event);
const registerAfter = (context) => (fn) => context.after(fn);
const pushTo = (arr) => (item) => arr.push(item);
const fetchUrl = (url) => globalThis.fetch(url);
const fetchWith = (init) => (url) => globalThis.fetch(url, init);

const HASH_BY_ALG = { ES384: "sha384", ES512: "sha512", RS256: "sha256" };

const createMockState = ({ injectBadNonceOn = [] }) => ({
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
});

const createVerifyRequestJws =
  ({ state }) =>
  ({ rawBody, expectedUrl }) =>
    pipe(
      rawBody,
      JSON.parse,
      (jws) => ({
        jws,
        header: JSON.parse(
          Buffer.from(jws.protected, "base64url").toString("utf8")
        ),
      }),
      tap(({ header }) => assert.equal(header.url, expectedUrl)),
      switchCase(
        not(({ header }) => state.activeNonces.delete(header.nonce)),
        () => ({ badNonce: true }),
        pipe(
          assign({
            publicKey: ({ header }) =>
              switchCase(
                () => header.kid,
                () => state.accounts.get(header.kid).publicKey,
                () =>
                  pipe(
                    () => ({ key: header.jwk, format: "jwk" }),
                    createPublicKey
                  )()
              )(),
          }),
          tap(({ jws, header, publicKey }) =>
            pipe(
              HASH_BY_ALG,
              get(header.alg),
              tap((hash) =>
                assert.ok(hash, `Unexpected JWS alg: ${header.alg}`)
              ),
              (hash) =>
                verify(
                  hash,
                  Buffer.from(`${jws.protected}.${jws.payload}`),
                  {
                    key: publicKey,
                    dsaEncoding: switchCase(
                      () => header.alg.startsWith("ES"),
                      "ieee-p1363",
                      undefined
                    )(),
                  },
                  Buffer.from(jws.signature, "base64url")
                ),
              assertEqual(true)
            )
          ),
          all({
            badNonce: false,
            header: get("header"),
            publicKey: get("publicKey"),
            payload: pipe(
              get("jws.payload"),
              unless(
                eq(identity, ""),
                pipe(
                  (b64) => Buffer.from(b64, "base64url").toString("utf8"),
                  JSON.parse
                )
              )
            ),
          })
        )
      )
    );

const createPollHeaders = ({ retryAfterHeader = "0" }) =>
  pipe(
    () => retryAfterHeader,
    when(isFunction, (value) => value()),
    switchCase(
      eq(identity, ""),
      () => ({}),
      objOf("Retry-After")
    )
  );

const allAuthorized = (state) =>
  pipe(
    get("order.authorizations", []),
    every(
      pipe((url) => state.authzs.get(url), eq(get("authz.status"), "valid"))
    )
  );

const failAuthorization = (domain) =>
  pipe(
    tap((entry) => (entry.authz.status = "invalid")),
    get("authz.challenges.0"),
    tap((challenge) => (challenge.status = "invalid")),
    tap(
      (challenge) =>
        (challenge.error = {
          type: "urn:ietf:params:acme:error:unauthorized",
          detail: `Invalid response from ${domain}`,
        })
    )
  );

const completeAuthorization = ({ state, delayOrderReady }) =>
  pipe(
    tap((entry) => (entry.authz.status = "valid")),
    tap(
      pipe(
        get("authz.challenges"),
        forEach((challenge) => (challenge.status = "valid"))
      )
    ),
    pipe(get("orderUrl"), (orderUrl) => state.orders.get(orderUrl)),
    tap.if(
      and(
        Boolean,
        not(() => delayOrderReady),
        allAuthorized(state)
      ),
      (entry) => (entry.order.status = "ready")
    )
  );

const createHandleAuthzPoll =
  ({
    failChallengeFor,
    delayOrderReady,
    pollsBeforeValid = 1,
    state,
    sendJson,
    pollHeadersOf,
  }) =>
  ({ res, url }) =>
    pipe(
      url,
      (u) => state.authzs.get(u),
      tap.if(
        eq(get("authz.status"), "processing"),
        pipe(
          tap((entry) => (entry.polls += 1)),
          tap.if(
            gte(get("polls"), pollsBeforeValid),
            switchCase(
              eq(get("authz.identifier.value"), failChallengeFor),
              failAuthorization(failChallengeFor),
              completeAuthorization({ state, delayOrderReady })
            )
          )
        )
      ),
      (entry) =>
        sendJson(res)({
          status: 200,
          body: entry.authz,
          headers: pollHeadersOf(),
        })
    );

const mockCertificate = pipe(
  get("order.identifiers"),
  pluck("value"),
  callProp("join", ","),
  prepend("cert-for-"),
  Buffer.from,
  callProp("toString", "base64"),
  (encoded) =>
    `-----BEGIN CERTIFICATE-----\n${encoded}\n-----END CERTIFICATE-----\n`
);

const createHandleOrderPoll =
  ({
    delayOrderReady,
    overrideCertificateBody,
    omitCertificateUrl,
    failOrderOnPoll,
    failOrderWithoutDetail,
    omitFinalizeOnOrderPoll,
    state,
    sendJson,
    pollHeadersOf,
  }) =>
  ({ res, url }) =>
    pipe(
      url,
      (u) => state.orders.get(u),
      tap(
        switchCase(
          and(() => delayOrderReady, eq(get("order.status"), "pending")),
          switchCase(
            allAuthorized(state),
            pipe(
              tap((entry) => (entry.readyPolls += 1)),
              tap.if(
                gte(get("readyPolls"), 2),
                (entry) => (entry.order.status = "ready")
              )
            ),
            identity
          ),
          eq(get("order.status"), "processing"),
          pipe(
            tap((entry) => (entry.polls += 1)),
            switchCase(
              () => failOrderOnPoll,
              pipe(
                tap((entry) => (entry.order.status = "invalid")),
                tap.if(
                  not(() => failOrderWithoutDetail),
                  (entry) =>
                    (entry.order.error = {
                      type: "urn:ietf:params:acme:error:serverInternal",
                      detail: "CA issuance failed",
                    })
                )
              ),
              pipe(
                tap((entry) => (entry.order.status = "valid")),
                tap.if(
                  not(() => omitCertificateUrl),
                  (entry) => (entry.order.certificate = entry.certUrl)
                ),
                (entry) =>
                  state.certificates.set(
                    entry.certUrl,
                    overrideCertificateBody ?? mockCertificate(entry)
                  )
              )
            )
          ),
          identity
        )
      ),
      (entry) =>
        sendJson(res)({
          status: 200,
          body: switchCase(
            () => omitFinalizeOnOrderPoll,
            () => ({ ...entry.order, finalize: undefined }),
            () => entry.order
          )(),
          headers: pollHeadersOf(),
        })
    );

const createHandleVerifiedPost =
  ({
    omitLocationOn = [],
    injectChallengeToken,
    overrideAuthzUrl,
    overrideFinalizeUrl,
    overrideAccountLocation,
    overrideOrderLocation,
    initialAuthzStatus,
    overrideCertificateContentType,
    immediateValidOrder,
    state,
    nextNonce,
    sendJson,
    handleAuthzPoll,
    handleOrderPoll,
  }) =>
  ({ req, res, url, payload, publicKey }) =>
    switchCase(
      eq(() => req.url, "/new-account"),
      () =>
        pipe(
          state,
          (s) => (s.accountSeq += 1),
          String,
          prepend(`${state.baseUrl}/acct/`),
          (accountUrl) => ({
            accountUrl,
            account: {
              status: "valid",
              contact: payload.contact ?? [],
              orders: `${accountUrl}/orders`,
            },
          }),
          tap(({ accountUrl, account }) =>
            state.accounts.set(accountUrl, { account, publicKey })
          ),
          ({ accountUrl, account }) =>
            sendJson(res)({
              status: 201,
              body: account,
              headers: switchCase(
                () => omitLocationOn.includes("/new-account"),
                () => ({}),
                () => ({ Location: overrideAccountLocation ?? accountUrl })
              )(),
            })
        ),
      eq(() => req.url, "/new-order"),
      () =>
        pipe(
          state,
          (s) => (s.orderSeq += 1),
          (id) => ({ id, orderUrl: `${state.baseUrl}/order/${id}` }),
          assign({
            authzUrls: ({ id, orderUrl }) =>
              pipe(
                payload,
                get("identifiers"),
                map((identifier, idx) =>
                  pipe(
                    () =>
                      overrideAuthzUrl ?? `${state.baseUrl}/authz/${id}-${idx}`,
                    (authzUrl) => ({
                      authzUrl,
                      token: injectChallengeToken ?? `tok-${id}-${idx}`,
                      httpChallengeUrl: `${authzUrl}/http`,
                      dnsChallengeUrl: `${authzUrl}/dns`,
                    }),
                    assign({
                      authz: ({
                        token,
                        httpChallengeUrl,
                        dnsChallengeUrl,
                      }) => ({
                        status: initialAuthzStatus ?? "pending",
                        identifier,
                        challenges: [
                          {
                            type: "http-01",
                            url: httpChallengeUrl,
                            status: initialAuthzStatus ?? "pending",
                            token,
                          },
                          {
                            type: "dns-01",
                            url: dnsChallengeUrl,
                            status: initialAuthzStatus ?? "pending",
                            token,
                          },
                        ],
                      }),
                    }),
                    tap(({ authzUrl, authz }) =>
                      state.authzs.set(authzUrl, { authz, polls: 0, orderUrl })
                    ),
                    tap(({ authzUrl, httpChallengeUrl }) =>
                      state.challenges.set(httpChallengeUrl, authzUrl)
                    ),
                    tap(({ authzUrl, dnsChallengeUrl }) =>
                      state.challenges.set(dnsChallengeUrl, authzUrl)
                    ),
                    get("authzUrl")
                  )()
                )
              ),
          }),
          assign({
            order: ({ id, orderUrl, authzUrls }) => ({
              status: switchCase(
                () => immediateValidOrder,
                "valid",
                "pending"
              )(),
              identifiers: payload.identifiers,
              authorizations: authzUrls,
              finalize: overrideFinalizeUrl ?? `${orderUrl}/finalize`,
              ...switchCase(
                () => immediateValidOrder,
                () => ({ certificate: `${state.baseUrl}/cert/${id}` }),
                () => ({})
              )(),
            }),
          }),
          tap(({ id }) =>
            when(
              () => immediateValidOrder,
              () =>
                state.certificates.set(
                  `${state.baseUrl}/cert/${id}`,
                  `-----BEGIN CERTIFICATE-----\n${Buffer.from(
                    "pre-valid-cert"
                  ).toString("base64")}\n-----END CERTIFICATE-----\n`
                )
            )()
          ),
          tap(({ id, orderUrl, order }) =>
            state.orders.set(orderUrl, {
              order,
              polls: 0,
              readyPolls: 0,
              finalized: false,
              certUrl: `${state.baseUrl}/cert/${id}`,
            })
          ),
          ({ orderUrl, order }) =>
            sendJson(res)({
              status: 201,
              body: order,
              headers: switchCase(
                () => omitLocationOn.includes("/new-order"),
                () => ({}),
                () => ({ Location: overrideOrderLocation ?? orderUrl })
              )(),
            })
        ),
      () => state.authzs.has(url),
      pipe(() => ({ res, url }), handleAuthzPoll),
      () => state.challenges.has(url),
      () =>
        pipe(
          url,
          (u) => state.challenges.get(u),
          (authzUrl) => state.authzs.get(authzUrl),
          pipe(
            tap((entry) => (entry.authz.status = "processing")),
            get("authz.challenges"),
            find(eq(get("url"), url)),
            tap((challenge) => (challenge.status = "processing")),
            (challenge) => sendJson(res)({ status: 200, body: challenge })
          )
        ),
      () => url.endsWith("/finalize"),
      () =>
        pipe(
          url,
          orderPathFromFinalize,
          (orderUrl) => state.orders.get(orderUrl),
          switchCase(
            not(eq(get("order.status"), "ready")),
            () =>
              sendJson(res)({
                status: 403,
                body: {
                  type: "urn:ietf:params:acme:error:orderNotReady",
                  detail: 'Order\'s status is not "ready"',
                },
              }),
            pipe(
              tap(pipe(() => gt(payload.csr.length, 20)(), assert.ok)),
              tap((entry) => (entry.finalized = true)),
              tap((entry) => (entry.order.status = "processing")),
              (entry) => sendJson(res)({ status: 200, body: entry.order })
            )
          )
        ),
      () => state.orders.has(url),
      pipe(() => ({ res, url }), handleOrderPoll),
      () => state.certificates.has(url),
      pipe(
        () => ({
          res,
          nextNonce,
          certificates: state.certificates,
          url,
          contentType: overrideCertificateContentType,
        }),
        sendCertificate
      ),
      eq(() => req.url, "/revoke-cert"),
      pipe(
        tap(() => state.revocations.push(payload)),
        () => sendJson(res)({ status: 200, body: null })
      ),
      () =>
        sendJson(res)({
          status: 404,
          body: {
            type: "urn:ietf:params:acme:error:malformed",
            detail: `Unknown endpoint ${req.url}`,
          },
        })
    )();

const createHandlePost =
  ({
    invalidatePriorNoncesOnBadNonce,
    state,
    sendJson,
    verifyRequestJws,
    handleVerifiedPost,
  }) =>
  ({ req, res, url }) =>
    pipe(
      req,
      text,
      pipe(
        (rawBody) => ({ rawBody, expectedUrl: url }),
        verifyRequestJws
      ),
      switchCase(
        or(get("badNonce"), () => state.badNonceRemaining.includes(req.url)),
        pipe(
          tap(() =>
            pipe(
              req,
              get("url"),
              (u) => state.badNonceRemaining.indexOf(u),
              unless(eq(identity, -1), (idx) =>
                state.badNonceRemaining.splice(idx, 1)
              )
            )
          ),
          tap.if(
            () => invalidatePriorNoncesOnBadNonce,
            () => state.activeNonces.clear()
          ),
          () =>
            sendJson(res)({
              status: 400,
              body: {
                type: "urn:ietf:params:acme:error:badNonce",
                detail: "JWS has an invalid anti-replay nonce",
              },
            })
        ),
        ({ payload, publicKey }) =>
          pipe(
            () => ({ req, res, url, payload, publicKey }),
            handleVerifiedPost
          )()
      )
    );

const listenMock = ({
  context,
  overrideDirectory,
  errorResponseOn = {},
  redirectOn = [],
  stallOn = [],
  injectReplayNonce,
  state,
  nextNonce,
  sendJson,
  handlePost,
}) =>
  pipe(
    () =>
      createServer((req, res) =>
        pipe(
          { req, res },
          assign({ url: () => `${state.baseUrl}${req.url}` }),
          switchCase(
            () => stallOn.includes(req.url),
            () =>
              setTimeout(
                () =>
                  unless(
                    () => res.writableEnded,
                    () =>
                      sendJson(res)({
                        status: 200,
                        body: { status: "valid" },
                        headers: { Location: `${state.baseUrl}/acct/stalled` },
                      })
                  )(),
                200
              ).unref(),
            () => redirectOn.includes(req.url),
            () =>
              pipe(state, get("baseUrl"), append("/redirected"), (location) =>
                pipe(
                  res,
                  tap(callProp("writeHead", 302, { Location: location })),
                  tap(callProp("end", ""))
                )
              ),
            () => Boolean(errorResponseOn[req.url]),
            () =>
              pipe(
                errorResponseOn,
                get([req.url]),
                ({ status, contentType, body }) =>
                  pipe(
                    () => ({
                      res,
                      nextNonce,
                      status,
                      contentType: contentType ?? "text/plain",
                      body,
                    }),
                    sendWithNonce
                  )()
              ),
            and(eq(get("req.method"), "GET"), eq(get("req.url"), "/directory")),
            pipe(
              () => ({
                res,
                baseUrl: state.baseUrl,
                overrides: overrideDirectory,
              }),
              sendDirectory
            ),
            and(
              eq(get("req.method"), "HEAD"),
              eq(get("req.url"), "/new-nonce")
            ),
            pipe(
              () => ({ res, nextNonce, override: injectReplayNonce }),
              sendNonce
            ),
            handlePost
          )
        )
      ),
    tap(callProp("listen", 0, "127.0.0.1")),
    tap(waitFor("listening")),
    tap(pipe(closeHttpServer, registerAfter(context))),
    tap(
      (server) => (state.baseUrl = `http://127.0.0.1:${server.address().port}`)
    ),
    () => ({
      directoryUrl: `${state.baseUrl}/directory`,
      revocations: state.revocations,
      baseUrl: state.baseUrl,
    })
  )();

const startMockAcme = ({ context, ...options }) =>
  pipe(
    { ...options, context },
    assign({ state: createMockState, pollHeadersOf: createPollHeaders }),
    assign({
      nextNonce: createNextNonce("nonce-"),
      verifyRequestJws: createVerifyRequestJws,
    }),
    assign({ sendJson: createSendJson }),
    assign({
      handleAuthzPoll: createHandleAuthzPoll,
      handleOrderPoll: createHandleOrderPoll,
    }),
    assign({ handleVerifiedPost: createHandleVerifiedPost }),
    assign({ handlePost: createHandlePost }),
    listenMock
  );

const startMockAcmeFor = (mockOpts) => (context) =>
  startMockAcme({ ...mockOpts, context });

const setupClient = ({ mockOpts = {}, clientOpts = {} } = {}) =>
  pipe(
    startMockAcmeFor(mockOpts),
    assign({
      client: pipe(
        ({ directoryUrl }) => ({
          directoryUrl,
          pollIntervalMs: 1,
          ...clientOpts,
        }),
        createAcmeClient
      ),
      accountKey: generateAccountKey,
    })
  );

const setupAccount = ({
  mockOpts = {},
  clientOpts = {},
  accountOpts = {},
} = {}) =>
  pipe(
    setupClient({ mockOpts, clientOpts }),
    assign({
      acct: ({ client, accountKey }) =>
        client.createAccount({ accountKey, ...accountOpts }),
    })
  );

test(
  "obtainCertificate completes full http-01 flow for multiple domains",
  pipe(
    setupClient(),
    assign({
      domainKey: () => generateDomainKey(),
      presented: () => [],
      cleaned: () => [],
    }),
    tap(({ client }) => assert.ok(client.directory.newNonce)),
    tap(({ client }) => assert.ok(client.directory.newAccount)),
    tap(({ client }) => assert.ok(client.directory.newOrder)),
    tap(({ client }) => assert.ok(client.directory.revokeCert)),
    tap(({ client }) => assert.equal(client.getDirectory(), client.directory)),
    assign({
      acct: ({ client, accountKey }) =>
        client.createAccount({
          accountKey,
          contact: ["mailto:ops@example.com"],
        }),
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
          onChallengeCleanup: pipe(get("domain"), pushTo(cleaned)),
        }),
    }),
    tap(({ presented }) => assert.equal(presented.length, 2)),
    tap(({ presented }) =>
      assert.deepEqual(pipe(presented, pluck("domain")), [
        "example.com",
        "www.example.com",
      ])
    ),
    tap(({ presented, accountKey }) =>
      presented.forEach((item) =>
        assert.equal(
          item.keyAuthorization,
          keyAuthorization({ token: item.token, accountKey })
        )
      )
    ),
    tap(({ cleaned }) =>
      assert.deepEqual(cleaned, ["example.com", "www.example.com"])
    ),
    tap(({ result }) => assert.equal(result.order.status, "valid")),
    tap(({ result }) =>
      assert.match(result.certificate, /^-----BEGIN CERTIFICATE-----/)
    ),
    tap(({ result, domainKey }) => assert.equal(result.domainKey, domainKey))
  )
);

test(
  "obtainCertificate completes dns-01 challenge flow and generates a key when omitted",
  pipe(
    setupAccount(),
    assign({ dnsRecords: () => [] }),
    assign({
      result: ({ client, accountKey, acct, dnsRecords }) =>
        client.obtainCertificate({
          accountKey,
          accountUrl: acct.url,
          domains: ["tadispo.example"],
          challengeType: "dns-01",
          onChallenge: pipe(
            ({ domain, token, dns01 }) => ({
              domain,
              dns01,
              expected: dns01Value({ token, accountKey }),
            }),
            pushTo(dnsRecords)
          ),
        }),
    }),
    tap(({ dnsRecords }) => assert.equal(dnsRecords.length, 1)),
    tap(({ dnsRecords }) =>
      assert.equal(dnsRecords[0].dns01, dnsRecords[0].expected)
    ),
    tap(({ result }) => assert.ok(result.domainKey.privateKey)),
    tap(({ result }) => assert.equal(result.order.status, "valid"))
  )
);

test(
  "client automatically retries once on badNonce",
  pipe(
    setupAccount({ mockOpts: { injectBadNonceOn: ["/new-order"] } }),
    ({ client, accountKey, acct }) =>
      client.createOrder({
        accountKey,
        accountUrl: acct.url,
        domains: ["retry.example"],
      }),
    tap(({ order }) => assert.equal(order.status, "pending"))
  )
);

test(
  "obtainCertificate cleans up challenges and rejects when authorization fails",
  pipe(
    setupAccount({ mockOpts: { failChallengeFor: "bad.example" } }),
    assign({ cleaned: () => [] }),
    tap(({ client, accountKey, acct, cleaned }) =>
      assert.rejects(
        () =>
          client.obtainCertificate({
            accountKey,
            accountUrl: acct.url,
            domains: ["bad.example"],
            onChallengeCleanup: pipe(get("domain"), pushTo(cleaned)),
          }),
        /Invalid response from bad\.example/
      )
    ),
    tap(({ cleaned }) => assert.deepEqual(cleaned, ["bad.example"]))
  )
);

test(
  "revokeCertificate sends leaf DER base64url to revokeCert endpoint",
  pipe(
    setupAccount(),
    assign({ leafBytes: pipe(() => "sample-leaf-der", Buffer.from) }),
    assign({
      response: ({ client, accountKey, acct, leafBytes }) =>
        client.revokeCertificate({
          accountKey,
          accountUrl: acct.url,
          certificatePem: `-----BEGIN CERTIFICATE-----\n${leafBytes.toString(
            "base64"
          )}\n-----END CERTIFICATE-----\n`,
          reason: 4,
        }),
    }),
    tap(({ response }) => assert.equal(response.status, 200)),
    tap(({ revocations, leafBytes }) =>
      assert.deepEqual(revocations, [
        { certificate: leafBytes.toString("base64url"), reason: 4 },
      ])
    )
  )
);

test("rejects non-loopback http directory URLs unless allowInsecureHttp is enabled", () =>
  assert.rejects(
    () =>
      createAcmeClient({
        directoryUrl: "http://acme.example/directory",
        fetch: () => Promise.reject(new Error("should not be called")),
      }),
    /https|insecure/i
  ));

test("rejects cross-origin server URLs (SSRF protection) and disables HTTP redirects", (context) =>
  pipe(
    () =>
      pipe(
        context,
        setupAccount({
          mockOpts: {
            overrideDirectory: {
              newOrder: "http://169.254.169.254/latest/meta-data",
            },
          },
        }),
        ({ client, accountKey, acct }) =>
          assert.rejects(
            () =>
              client.createOrder({
                accountKey,
                accountUrl: acct.url,
                domains: ["ssrf.example"],
              }),
            /origin/i
          )
      ),
    () =>
      pipe(
        context,
        setupAccount({
          mockOpts: {
            overrideAuthzUrl: "http://169.254.169.254/latest/meta-data",
          },
        }),
        assign({
          orderRes: ({ client, accountKey, acct }) =>
            client.createOrder({
              accountKey,
              accountUrl: acct.url,
              domains: ["ssrf2.example"],
            }),
        }),
        ({ client, accountKey, acct, orderRes }) =>
          assert.rejects(
            () =>
              client.getAuthorizations({
                accountKey,
                accountUrl: acct.url,
                order: orderRes.order,
              }),
            /origin/i
          )
      ),
    () =>
      pipe([], (fetchCalls) =>
        pipe(
          context,
          setupAccount({
            mockOpts: { redirectOn: ["/new-order"] },
            clientOpts: {
              fetch: (...args) =>
                pipe(
                  args,
                  tap(pipe(get(1), pushTo(fetchCalls))),
                  ([url, init]) => globalThis.fetch(url, init)
                ),
            },
          }),
          tap(({ client, accountKey, acct }) =>
            assert.rejects(() =>
              client.createOrder({
                accountKey,
                accountUrl: acct.url,
                domains: ["redir.example"],
              })
            )
          ),
          tap(
            pipe(
              () => pipe(fetchCalls, every(eq(get("redirect"), "error"))),
              assert.ok
            )
          )
        )
      )
  )());

test("clamps excessive Retry-After delays to maxRetryDelayMs and times out stalled requests", (context) =>
  pipe(
    () =>
      pipe(
        context,
        setupAccount({
          mockOpts: { retryAfterHeader: "1", pollsBeforeValid: 2 },
          clientOpts: { maxRetryDelayMs: 5 },
        }),
        assign({ start: () => Date.now() }),
        assign({
          result: ({ client, accountKey, acct }) =>
            client.obtainCertificate({
              accountKey,
              accountUrl: acct.url,
              domains: ["capped.example"],
              onChallenge: () => undefined,
            }),
        }),
        tap(({ result }) => assert.equal(result.order.status, "valid")),
        tap(pipe(({ start }) => lt(Date.now() - start, 500)(), assert.ok))
      ),
    () =>
      pipe(
        context,
        setupClient({
          mockOpts: { stallOn: ["/new-account"] },
          clientOpts: { timeoutMs: 25 },
        }),
        ({ client, accountKey }) =>
          assert.rejects(
            () => client.createAccount({ accountKey }),
            or(
              eq(get("name"), "TimeoutError"),
              pipe(get("message"), (message) =>
                /timeout|aborted/i.test(message)
              )
            )
          )
      )
  )());

test(
  "rejects invalid challenge tokens from ACME server before invoking onChallenge",
  pipe(
    setupAccount({ mockOpts: { injectChallengeToken: "../../evil" } }),
    assign({ runtime: () => ({ called: false }) }),
    tap(({ client, accountKey, acct, runtime }) =>
      assert.rejects(
        () =>
          client.obtainCertificate({
            accountKey,
            accountUrl: acct.url,
            domains: ["evil.example"],
            onChallenge: () => (runtime.called = true),
          }),
        /token/i
      )
    ),
    tap(({ runtime }) => assert.equal(runtime.called, false))
  )
);

test(
  "handles concurrent getAuthorizations requests without nonce collisions",
  pipe(
    setupAccount({
      mockOpts: {
        injectBadNonceOn: ["/authz/1-0", "/authz/1-0", "/authz/1-1"],
      },
    }),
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
        client.getAuthorizations({
          accountKey,
          accountUrl: acct.url,
          order: orderRes.order,
        }),
    }),
    tap(({ authzs }) => assert.equal(authzs.length, 4))
  )
);

test(
  "preserves plain-text HTTP error bodies without corrupting Error properties",
  pipe(
    setupAccount({
      mockOpts: {
        errorResponseOn: {
          "/new-order": {
            status: 502,
            contentType: "text/plain",
            body: "Bad Gateway",
          },
        },
      },
    }),
    ({ client, accountKey, acct }) =>
      assert.rejects(
        () =>
          client.createOrder({
            accountKey,
            accountUrl: acct.url,
            domains: ["err.example"],
          }),
        pipe(
          tap((err) => assert.equal(err.status, 502)),
          tap((err) => assert.equal(err.message, "Bad Gateway")),
          tap((err) => assert.equal(err.detail, "Bad Gateway")),
          tap((err) => assert.equal(err["0"], undefined)),
          () => true
        )
      )
  )
);

test("rejects missing Location headers and missing accountUrl on kid endpoints", (context) =>
  pipe(
    () =>
      pipe(
        context,
        setupClient({ mockOpts: { omitLocationOn: ["/new-account"] } }),
        ({ client, accountKey }) =>
          assert.rejects(
            () => client.createAccount({ accountKey }),
            /Location/i
          )
      ),
    () =>
      pipe(
        context,
        setupAccount({ mockOpts: { omitLocationOn: ["/new-order"] } }),
        tap(({ client, accountKey, acct }) =>
          assert.rejects(
            () =>
              client.createOrder({
                accountKey,
                accountUrl: acct.url,
                domains: ["noloc.example"],
              }),
            /Location/i
          )
        ),
        ({ client, accountKey }) =>
          assert.rejects(
            () =>
              client.createOrder({ accountKey, domains: ["nokid.example"] }),
            /accountUrl/i
          )
      )
  )());

test(
  "waits for order status ready before calling finalize in obtainCertificate",
  pipe(
    setupAccount({ mockOpts: { delayOrderReady: true } }),
    ({ client, accountKey, acct }) =>
      client.obtainCertificate({
        accountKey,
        accountUrl: acct.url,
        domains: ["ready.example"],
        onChallenge: () => undefined,
      }),
    tap((result) => assert.equal(result.order.status, "valid"))
  )
);

test(
  "supports HTTP-date format in Retry-After header",
  pipe(
    setupAccount({
      mockOpts: {
        pollsBeforeValid: 2,
        retryAfterHeader: () => new Date(Date.now() + 20).toUTCString(),
      },
      clientOpts: { pollIntervalMs: 800, maxRetryDelayMs: 200 },
    }),
    assign({ start: () => Date.now() }),
    assign({
      result: ({ client, accountKey, acct }) =>
        client.obtainCertificate({
          accountKey,
          accountUrl: acct.url,
          domains: ["httpdate.example"],
          onChallenge: () => undefined,
        }),
    }),
    tap(({ result }) => assert.equal(result.order.status, "valid")),
    tap(pipe(({ start }) => lt(Date.now() - start, 500)(), assert.ok))
  )
);

test("rejects directory without valid newNonce origin and URLs with embedded credentials", () =>
  pipe(
    {
      mockFetch: () => Promise.reject(new Error("fetch should not be called")),
    },
    tap(({ mockFetch }) =>
      assert.rejects(
        () =>
          createAcmeClient({
            directory: { newAccount: "http://127.0.0.1:9999/new-account" },
            fetch: mockFetch,
          }),
        /directory|origin|newNonce/i
      )
    ),
    ({ mockFetch }) =>
      assert.rejects(
        () =>
          createAcmeClient({
            directoryUrl: "https://user:secret@acme.example/directory",
            fetch: mockFetch,
          }),
        /credentials/i
      )
  ));

test("enforces maxResponseBytes limit and rejects malformed Replay-Nonce headers", (context) =>
  pipe(
    () =>
      pipe(
        () => ({
          context,
          errorResponseOn: {
            "/directory": {
              status: 200,
              contentType: "application/json",
              body: JSON.stringify({ pad: "x".repeat(512) }),
            },
          },
        }),
        startMockAcme,
        ({ directoryUrl }) =>
          assert.rejects(
            () => createAcmeClient({ directoryUrl, maxResponseBytes: 64 }),
            /exceeds|too large|size/i
          )
      )(),
    () =>
      pipe(
        context,
        setupClient({
          mockOpts: { injectReplayNonce: "bad nonce with spaces!" },
        }),
        ({ client, accountKey }) =>
          assert.rejects(() => client.createAccount({ accountKey }), /nonce/i)
      )
  )());

test("validates cross-origin Location headers and resolves relative Location paths", (context) =>
  pipe(
    () =>
      pipe(
        context,
        setupClient({
          mockOpts: {
            overrideAccountLocation: "https://evil.example/acct/1",
          },
        }),
        ({ client, accountKey }) =>
          assert.rejects(() => client.createAccount({ accountKey }), /origin/i)
      ),
    () =>
      pipe(
        context,
        setupAccount({
          mockOpts: {
            overrideAccountLocation: "/acct/1",
            overrideOrderLocation: "/order/1",
          },
        }),
        tap(({ acct, baseUrl }) => assert.equal(acct.url, `${baseUrl}/acct/1`)),
        assign({
          orderRes: ({ client, accountKey, acct }) =>
            client.createOrder({
              accountKey,
              accountUrl: acct.url,
              domains: ["relative.example"],
            }),
        }),
        tap(({ orderRes, baseUrl }) =>
          assert.equal(orderRes.url, `${baseUrl}/order/1`)
        )
      )
  )());

test(
  "createOrder normalizes Unicode and uppercase domains to deduplicated Punycode identifiers",
  pipe(
    setupAccount(),
    ({ client, accountKey, acct }) =>
      client.createOrder({
        accountKey,
        accountUrl: acct.url,
        domains: ["BÜCHER.EXAMPLE", "bücher.example"],
      }),
    tap(({ order }) =>
      assert.deepEqual(order.identifiers, [
        { type: "dns", value: "xn--bcher-kva.example" },
      ])
    )
  )
);

test(
  "revokeCertificate rejects asynchronously on bad PEM/reason and supports domainKey JWK revocation",
  pipe(
    setupAccount(),
    tap(({ client, accountKey, acct }) =>
      pipe(
        () => ({
          badCall: client.revokeCertificate({
            accountKey,
            accountUrl: acct.url,
            certificatePem: "not-a-pem",
          }),
        }),
        tap(({ badCall }) => assert.equal(badCall instanceof Promise, true)),
        ({ badCall }) => assert.rejects(() => badCall, /Invalid PEM/)
      )()
    ),
    assign({
      leafBytes: pipe(() => "domain-key-revocation-der", Buffer.from),
      domainKey: () => generateDomainKey(),
    }),
    assign({
      pem: ({ leafBytes }) =>
        `-----BEGIN CERTIFICATE-----\n${leafBytes.toString(
          "base64"
        )}\n-----END CERTIFICATE-----\n`,
    }),
    tap(({ client, accountKey, acct, pem }) =>
      assert.rejects(
        () =>
          client.revokeCertificate({
            accountKey,
            accountUrl: acct.url,
            certificatePem: pem,
            reason: 7,
          }),
        /reason/i
      )
    ),
    assign({
      res: ({ client, domainKey, pem }) =>
        client.revokeCertificate({
          accountKey: domainKey,
          certificatePem: pem,
          reason: 1,
        }),
    }),
    tap(({ res }) => assert.equal(res.status, 200)),
    tap(({ revocations, leafBytes }) =>
      assert.deepEqual(revocations, [
        { certificate: leafBytes.toString("base64url"), reason: 1 },
      ])
    )
  )
);

test(
  "runs onChallengeCleanup when onChallenge throws and guards maxPollAttempts <= 0",
  pipe(
    setupAccount({ mockOpts: { pollsBeforeValid: 3 } }),
    assign({ cleaned: () => [], runtime: () => ({ postCount: 0 }) }),
    tap(({ client, accountKey, acct, cleaned }) =>
      assert.rejects(
        () =>
          client.obtainCertificate({
            accountKey,
            accountUrl: acct.url,
            domains: ["hookfail.example"],
            onChallenge: () =>
              Promise.reject(new Error("DNS provider API failed")),
            onChallengeCleanup: pipe(get("domain"), pushTo(cleaned)),
          }),
        /DNS provider API failed/
      )
    ),
    tap(({ cleaned }) => assert.deepEqual(cleaned, ["hookfail.example"])),
    assign({
      zeroPollClient: pipe(
        ({ directoryUrl, runtime }) => ({
          directoryUrl,
          fetch: (...args) =>
            switchCase(
              gt(() => (runtime.postCount += 1), 12),
              () => Promise.reject(new Error("infinite poll recursion")),
              () => globalThis.fetch(...args)
            )(),
          pollIntervalMs: 1,
          maxPollAttempts: 0,
        }),
        createAcmeClient
      ),
    }),
    ({ zeroPollClient, accountKey, acct }) =>
      assert.rejects(
        () =>
          zeroPollClient.obtainCertificate({
            accountKey,
            accountUrl: acct.url,
            domains: ["zeropoll.example"],
            onChallenge: () => undefined,
          }),
        /timed out/i
      )
  )
);

test("cancels oversized response stream and rejects JSON array directory/error responses cleanly", (context) =>
  pipe(
    { streamCancelled: false },
    tap((state) =>
      assert.rejects(
        () =>
          createAcmeClient({
            directoryUrl: "https://acme.example/directory",
            fetch: () =>
              Promise.resolve(
                new Response(
                  new ReadableStream({
                    pull: pipe(
                      all({
                        controller: identity,
                        chunk: () => new Uint8Array(128).fill(65),
                      }),
                      ({ controller, chunk }) => controller.enqueue(chunk)
                    ),
                    cancel: () => (state.streamCancelled = true),
                  }),
                  {
                    status: 200,
                    headers: { "Content-Type": "application/json" },
                  }
                )
              ),
            maxResponseBytes: 64,
          }),
        /exceeds/i
      )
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
                })
              ),
          }),
        /directory|JSON object/i
      )
    ),
    () =>
      pipe(
        context,
        setupAccount({
          mockOpts: {
            errorResponseOn: {
              "/new-order": {
                status: 400,
                contentType: "application/json",
                body: JSON.stringify(["array-err"]),
              },
            },
          },
        }),
        ({ client, accountKey, acct }) =>
          assert.rejects(
            () =>
              client.createOrder({
                accountKey,
                accountUrl: acct.url,
                domains: ["arrerr.example"],
              }),
            pipe(
              tap((err) => assert.equal(err.status, 400)),
              tap((err) => assert.equal(err["0"], undefined)),
              () => true
            )
          )
      )
  ));

test(
  "validates accountUrl origin on signedPost (prevents cross-origin kid injection)",
  pipe(setupClient(), ({ client, accountKey }) =>
    assert.rejects(
      () =>
        client.createOrder({
          accountKey,
          accountUrl: "https://evil.example/acct/1",
          domains: ["kid-ssrf.example"],
        }),
      /origin/i
    )
  )
);

test("fails fast on terminal authorizations before onChallenge and validates downloaded PEM & certificate URL", (context) =>
  pipe(
    () =>
      pipe(
        context,
        setupAccount({ mockOpts: { initialAuthzStatus: "invalid" } }),
        assign({ runtime: () => ({ called: false }) }),
        tap(({ client, accountKey, acct, runtime }) =>
          assert.rejects(
            () =>
              client.obtainCertificate({
                accountKey,
                accountUrl: acct.url,
                domains: ["already-invalid.example"],
                onChallenge: () => (runtime.called = true),
              }),
            /ended with status "invalid"/
          )
        ),
        tap(({ runtime }) => assert.equal(runtime.called, false))
      ),
    () =>
      pipe(
        context,
        setupAccount({ mockOpts: { omitCertificateUrl: true } }),
        ({ client, accountKey, acct }) =>
          assert.rejects(
            () =>
              client.obtainCertificate({
                accountKey,
                accountUrl: acct.url,
                domains: ["nocert.example"],
                onChallenge: () => undefined,
              }),
            /certificate URL/i
          )
      ),
    () =>
      pipe(
        context,
        setupAccount({
          mockOpts: {
            overrideCertificateBody: "<html>not a cert</html>",
            overrideCertificateContentType: "TEXT/HTML",
          },
        }),
        ({ client, accountKey, acct }) =>
          assert.rejects(
            () =>
              client.obtainCertificate({
                accountKey,
                accountUrl: acct.url,
                domains: ["badpem.example"],
                onChallenge: () => undefined,
              }),
            /PEM certificate/i
          )
      )
  )());

test("badNonce retry uses freshest Replay-Nonce instead of burning stale pooled nonces", (context) =>
  pipe(
    { runtime: { orderPollAttempts: 0 } },
    assign({
      ctx: ({ runtime }) =>
        pipe(
          context,
          setupAccount({
            mockOpts: {
              injectBadNonceOn: ["/order/1"],
              invalidatePriorNoncesOnBadNonce: true,
            },
            clientOpts: {
              fetch: (...args) =>
                pipe(
                  args,
                  tap.if(
                    pipe(first, String, callProp("endsWith", "/order/1")),
                    () => (runtime.orderPollAttempts += 1)
                  ),
                  ([url, init]) => globalThis.fetch(url, init)
                ),
            },
          })
        ),
    }),
    assign({
      seed: ({ ctx }) =>
        ctx.client.createOrder({
          accountKey: ctx.accountKey,
          accountUrl: ctx.acct.url,
          domains: [
            "seed1.example",
            "seed2.example",
            "seed3.example",
            "seed4.example",
            "seed5.example",
          ],
        }),
    }),
    tap(({ ctx, seed }) =>
      ctx.client.getAuthorizations({
        accountKey: ctx.accountKey,
        accountUrl: ctx.acct.url,
        order: seed.order,
      })
    ),
    assign({
      fetched: ({ ctx, seed }) =>
        ctx.client.getOrder({
          accountKey: ctx.accountKey,
          accountUrl: ctx.acct.url,
          orderUrl: seed.url,
        }),
    }),
    tap(({ fetched }) => assert.equal(fetched.status, "pending")),
    tap(({ runtime }) => assert.equal(runtime.orderPollAttempts, 2))
  ));

test("covers createAccount/createOrder optional fields, pre-valid orders, missing challenge type, cleanup errors, invalid orders, and Retry-After fallbacks", (context) =>
  pipe(
    generateAccountKey,
    objOf("accountKey"),
    tap(({ accountKey }) =>
      pipe(
        context,
        pipe(
          all({
            context: identity,
            initialAuthzStatus: "valid",
            immediateValidOrder: true,
          }),
          startMockAcme
        ),
        assign({
          dirObj: pipe(get("directoryUrl"), fetchUrl, callProp("json")),
        }),
        assign({
          directClient: pipe(
            all({ directory: get("dirObj"), pollIntervalMs: 1 }),
            createAcmeClient
          ),
        }),
        assign({
          acct: ({ directClient }) =>
            directClient.createAccount({
              accountKey,
              onlyReturnExisting: true,
            }),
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
        tap(({ preValidResult }) =>
          assert.equal(preValidResult.order.status, "valid")
        ),
        assign({
          revokeNoReason: ({ directClient, acct, preValidResult }) =>
            directClient.revokeCertificate({
              accountKey,
              accountUrl: acct.url,
              certificatePem: preValidResult.certificate,
            }),
        }),
        tap(({ revokeNoReason }) => assert.equal(revokeNoReason.status, 200)),
        tap(({ revocations }) => assert.equal(revocations[0].reason, undefined))
      )
    ),
    tap(() =>
      pipe(
        context,
        setupAccount({
          mockOpts: {
            pollsBeforeValid: 2,
            retryAfterHeader: "",
            omitFinalizeOnOrderPoll: true,
          },
        }),
        tap(({ client, accountKey, acct }) =>
          assert.rejects(
            () =>
              client.obtainCertificate({
                accountKey,
                accountUrl: acct.url,
                domains: ["noalpn.example"],
                challengeType: "tls-alpn-01",
              }),
            /No tls-alpn-01 challenge offered/
          )
        ),
        tap(({ client, accountKey, acct }) =>
          assert.rejects(
            () =>
              client.obtainCertificate({
                accountKey,
                accountUrl: acct.url,
                domains: ["cleanupboom.example"],
                onChallenge: () => Promise.reject(new Error("setup failed")),
                onChallengeCleanup: () =>
                  Promise.reject(new Error("cleanup also failed")),
              }),
            /setup failed/
          )
        ),
        assign({
          okWithEmptyRetryAfter: ({ client, accountKey, acct }) =>
            client.obtainCertificate({
              accountKey,
              accountUrl: acct.url,
              domains: ["emptyretry.example"],
              onChallenge: () => undefined,
            }),
        }),
        tap(({ okWithEmptyRetryAfter }) =>
          assert.equal(okWithEmptyRetryAfter.order.status, "valid")
        )
      )
    ),
    tap(() =>
      pipe(
        context,
        setupAccount({
          mockOpts: {
            pollsBeforeValid: 2,
            retryAfterHeader: "not-a-valid-date-or-number",
            failOrderOnPoll: true,
          },
        }),
        ({ client, accountKey, acct }) =>
          assert.rejects(
            () =>
              client.obtainCertificate({
                accountKey,
                accountUrl: acct.url,
                domains: ["orderfail.example"],
                onChallenge: () => undefined,
              }),
            /CA issuance failed/
          )
      )
    ),
    tap(() =>
      pipe(
        context,
        setupAccount({
          mockOpts: { failOrderOnPoll: true, failOrderWithoutDetail: true },
        }),
        ({ client, accountKey, acct }) =>
          assert.rejects(
            () =>
              client.obtainCertificate({
                accountKey,
                accountUrl: acct.url,
                domains: ["orderfail2.example"],
                onChallenge: () => undefined,
              }),
            /ended with status "invalid"/
          )
      )
    ),
    () =>
      pipe(
        context,
        setupClient({ mockOpts: { overrideAccountLocation: "http://[::1" } }),
        ({ client, accountKey }) =>
          assert.rejects(
            () => client.createAccount({ accountKey }),
            /Invalid Location header/
          )
      )
  )());
