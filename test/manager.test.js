import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createPublicKey, verify } from "node:crypto";
import { once } from "node:events";
import { writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { text } from "node:stream/consumers";
import { test } from "node:test";
import {
  all,
  and,
  assign,
  callProp,
  eq,
  get,
  gt,
  identity,
  isFunction,
  lte,
  map,
  not,
  or,
  pipe,
  prepend,
  size,
  some,
  switchCase,
  tap,
  tryCatch,
  unless,
  when,
} from "riocuru";
import { manageCertificate, startChallengeHttpServer } from "../index.js";
import { end } from "../http.js";
import {
  closeHttpServer,
  createNextNonce,
  createSendJson,
  orderPathFromFinalize,
  sendCertificate,
  sendDirectory,
  sendNonce,
  joinIn,
  makeTempDir,
} from "./helpers.js";

const assertEqual = (expected) => (actual) => assert.equal(actual, expected);
const waitFor = (event) => (emitter) => once(emitter, event);
const fetchUrl = (url) => globalThis.fetch(url);
const writeUtf8 = (content) => (filePath) => writeFile(filePath, content, "utf8");
const registerAfter = (context) => (fn) => context.after(fn);
const pushTo = (arr) => (item) => arr.push(item);

const makeSelfSignedCertPem = ({ days, cn = "managed.example" }) =>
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
    { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }
  );

const waitForErrors = ({ errors, remaining = 40 }) =>
  pipe(
    errors,
    unless(
      or(
        pipe(size, gt(identity, 0)),
        lte(() => remaining, 0)
      ),
      () =>
        pipe(
          () => new Promise((r) => setTimeout(r, 10)),
          pipe(
            () => ({ errors, remaining: remaining - 1 }),
            waitForErrors
          )
        )()
    )
  );

const HASH_BY_ALG = { ES384: "sha384", ES512: "sha512", RS256: "sha256" };

const createMockState = () => ({
  nonceSeq: 0,
  activeNonces: new Set(),
  baseUrl: "",
  accountSeq: 0,
  orderSeq: 0,
  failNextOrder: false,
  accounts: new Map(),
  orders: new Map(),
  authzs: new Map(),
  challenges: new Map(),
  certificates: new Map(),
  presentedTokens: [],
});

const createVerifySignedPost = ({ state }) =>
  pipe(
    JSON.parse,
    (jws) => ({
      jws,
      header: JSON.parse(
        Buffer.from(jws.protected, "base64url").toString("utf8")
      ),
    }),
    tap(
      pipe(
        ({ header }) => state.activeNonces.delete(header.nonce),
        assert.ok
      )
    ),
    assign({
      publicKey: ({ header }) =>
        switchCase(
          () => header.kid,
          () => state.accounts.get(header.kid).publicKey,
          pipe(() => ({ key: header.jwk, format: "jwk" }), createPublicKey)
        )(),
    }),
    tap(({ jws, header, publicKey }) =>
      assert.equal(
        verify(
          HASH_BY_ALG[header.alg],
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
        true
      )
    ),
    all({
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
  );

const createHandlePost =
  ({
    certDays,
    verifyChallengeHttp,
    state,
    nextNonce,
    sendJson,
    verifySignedPost,
  }) =>
  ({ req, res, url }) =>
    pipe(
      req,
      text,
      verifySignedPost,
      switchCase(
        eq(() => req.url, "/new-account"),
        ({ publicKey, payload }) =>
          pipe(
            state,
            (s) => (s.accountSeq += 1),
            String,
            prepend(`${state.baseUrl}/acct/`),
            tap((accountUrl) =>
              state.accounts.set(accountUrl, {
                publicKey,
                contact: payload.contact,
              })
            ),
            (accountUrl) =>
              sendJson(res)({
                status: 201,
                body: { status: "valid", contact: payload.contact },
                headers: { Location: accountUrl },
              })
          ),
        eq(() => req.url, "/new-order"),
        switchCase(
          () => state.failNextOrder,
          pipe(
            tap(() => (state.failNextOrder = false)),
            () =>
              sendJson(res)({
                status: 500,
                body: { detail: "Simulated renewal outage" },
              })
          ),
          ({ payload }) =>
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
                        idx,
                        String,
                        prepend(`${state.baseUrl}/authz/${id}-`),
                        (authzUrl) => ({
                          authzUrl,
                          challenge: {
                            type: "http-01",
                            url: `${authzUrl}/http`,
                            status: "pending",
                            token: `mgr-tok-${id}-${idx}`,
                          },
                        }),
                        assign({
                          authz: ({ challenge }) => ({
                            status: "pending",
                            identifier,
                            challenges: [challenge],
                          }),
                        }),
                        tap(({ authzUrl, authz }) =>
                          state.authzs.set(authzUrl, { authz, orderUrl })
                        ),
                        tap(({ authzUrl, challenge }) =>
                          state.challenges.set(challenge.url, authzUrl)
                        ),
                        get("authzUrl")
                      )
                    )
                  ),
              }),
              assign({
                order: ({ orderUrl, authzUrls }) => ({
                  status: "pending",
                  identifiers: payload.identifiers,
                  authorizations: authzUrls,
                  finalize: `${orderUrl}/finalize`,
                }),
              }),
              tap(({ id, orderUrl, order }) =>
                state.orders.set(orderUrl, {
                  order,
                  certUrl: `${state.baseUrl}/cert/${id}`,
                })
              ),
              ({ orderUrl, order }) =>
                sendJson(res)({
                  status: 201,
                  body: order,
                  headers: { Location: orderUrl },
                })
            )
        ),
        () => state.authzs.has(url),
        () =>
          pipe(
            url,
            (u) => state.authzs.get(u),
            tap(
              switchCase(
                eq(get("authz.status"), "processing"),
                (entry) =>
                  pipe(
                    entry,
                    get("authz.challenges.0"),
                    tap((challenge) =>
                      when(
                        () => Boolean(verifyChallengeHttp),
                        () =>
                          pipe(
                            challenge,
                            get("token"),
                            verifyChallengeHttp,
                            (served) =>
                              state.presentedTokens.push({
                                token: challenge.token,
                                served,
                              })
                          )
                      )()
                    ),
                    tap(() => (entry.authz.status = "valid")),
                    tap((challenge) => (challenge.status = "valid")),
                    tap(
                      () =>
                        (state.orders.get(entry.orderUrl).order.status =
                          "ready")
                    )
                  ),
                identity
              )
            ),
            (entry) =>
              sendJson(res)({
                status: 200,
                body: entry.authz,
                headers: { "Retry-After": "0" },
              })
          ),
        () => state.challenges.has(url),
        () =>
          pipe(
            url,
            (u) => state.challenges.get(u),
            (authzUrl) => state.authzs.get(authzUrl),
            tap((entry) => (entry.authz.status = "processing")),
            tap((entry) => (entry.authz.challenges[0].status = "processing")),
            (entry) =>
              sendJson(res)({ status: 200, body: entry.authz.challenges[0] })
          ),
        () => url.endsWith("/finalize"),
        () =>
          pipe(
            url,
            orderPathFromFinalize,
            (orderUrl) => state.orders.get(orderUrl),
            tap((entry) => (entry.order.status = "valid")),
            tap((entry) => (entry.order.certificate = entry.certUrl)),
            tap((entry) =>
              state.certificates.set(
                entry.certUrl,
                makeSelfSignedCertPem({
                  days: certDays,
                  cn: entry.order.identifiers[0].value,
                })
              )
            ),
            (entry) => sendJson(res)({ status: 200, body: entry.order })
          ),
        () => state.orders.has(url),
        () =>
          sendJson(res)({
            status: 200,
            body: state.orders.get(url).order,
            headers: { "Retry-After": "0" },
          }),
        () => state.certificates.has(url),
        pipe(
          () => ({
            res,
            nextNonce,
            certificates: state.certificates,
            url,
          }),
          sendCertificate
        ),
        () => sendJson(res)({ status: 404, body: { detail: "Not found" } })
      )
    );

const listenMock = ({ context, state, nextNonce, handlePost }) =>
  pipe(
    () =>
      createServer((req, res) =>
        pipe(
          { req, res },
          assign({ url: () => `${state.baseUrl}${req.url}` }),
          tryCatch(
            switchCase(
              and(
                eq(get("req.method"), "GET"),
                eq(get("req.url"), "/directory")
              ),
              pipe(() => ({ res, baseUrl: state.baseUrl }), sendDirectory),
              and(
                eq(get("req.method"), "HEAD"),
                eq(get("req.url"), "/new-nonce")
              ),
              pipe(() => ({ res, nextNonce }), sendNonce),
              handlePost
            ),
            (err) =>
              pipe(
                res,
                tap.if(not(get("headersSent")), callProp("writeHead", 500)),
                () => err,
                String,
                end(res)
              )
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
      accounts: state.accounts,
      presentedTokens: state.presentedTokens,
      setFailNextOrder: (value) => (state.failNextOrder = value),
    })
  )();

const startMockAcmeForManager = ({
  context,
  certDays = 90,
  verifyChallengeHttp,
}) =>
  pipe(
    { context, certDays, verifyChallengeHttp },
    assign({ state: createMockState }),
    assign({
      nextNonce: createNextNonce("mgr-nonce-"),
      verifySignedPost: createVerifySignedPost,
    }),
    assign({ sendJson: createSendJson }),
    assign({ handlePost: createHandlePost }),
    listenMock
  );

test("startChallengeHttpServer serves challenges, 404s unknown tokens, and redirects other paths", (context) =>
  pipe(
    () => new Map([["abc-token", "abc-token.thumbprint"]]),
    startChallengeHttpServer({ port: 0 }),
    tap(pipe(closeHttpServer, registerAfter(context))),
    tap(pipe(startChallengeHttpServer, isFunction, assert.ok)),
    (server) => ({ port: server.address().port }),
    tap(({ port }) =>
      pipe(
        () =>
          `http://127.0.0.1:${port}/.well-known/acme-challenge/abc-token`,
        globalThis.fetch,
        tap((hit) => assert.equal(hit.status, 200)),
        callProp("text"),
        assertEqual("abc-token.thumbprint")
      )()
    ),
    tap(({ port }) =>
      pipe(
        () =>
          `http://127.0.0.1:${port}/.well-known/acme-challenge/missing`,
        globalThis.fetch,
        tap((miss) => assert.equal(miss.status, 404)),
        callProp("text"),
        assertEqual("Not found")
      )()
    ),
    ({ port }) =>
      pipe(
        () =>
          globalThis.fetch(`http://127.0.0.1:${port}/hello?x=1`, {
            redirect: "manual",
          }),
        tap((redir) => assert.equal(redir.status, 301)),
        tap((redir) =>
          assert.equal(
            redir.headers.get("location"),
            `https://127.0.0.1:${port}/hello?x=1`
          )
        )
      )()
  )());

test("manageCertificate validates domains, contact, and stateDir", (context) =>
  pipe("acme-mgr-val-", makeTempDir(context), (stateDir) =>
    pipe(
      [
        [
          { domains: [], contact: ["ops@a.example"], stateDir },
          /domains is required/,
        ],
        [
          { domains: ["a.example"], contact: [], stateDir },
          /contact is required/,
        ],
        [
          { domains: ["a.example"], contact: ["ops@a.example"], stateDir: "" },
          /stateDir is required/,
        ],
      ],
      map(([opts, pattern]) =>
        assert.rejects(() => manageCertificate(opts), pattern)
      )
    )
  ));

test("manageCertificate issues, serves HTTP-01 challenges, reuses, renews, and schedules renewal", (context) =>
  pipe(
    () => ({
      runtime: { challengePort: 0 },
      stalePem: makeSelfSignedCertPem({ days: 5, cn: "managed.example" }),
      customHookEvents: [],
    }),
    assign({
      stateDir: () => pipe("acme-mgr-life-", makeTempDir(context)),
      stateDir2: () => pipe("acme-mgr-custom-", makeTempDir(context)),
      stateDir3: () => pipe("acme-mgr-http01-", makeTempDir(context)),
      acme: pipe(
        ({ runtime }) => ({
          context,
          certDays: 90,
          verifyChallengeHttp: (token) =>
            switchCase(
              not(() => runtime.challengePort),
              "",
              () =>
                pipe(
                  token,
                  prepend(
                    `http://127.0.0.1:${runtime.challengePort}/.well-known/acme-challenge/`
                  ),
                  fetchUrl,
                  tap((res) => assert.equal(res.status, 200)),
                  callProp("text")
                )
            )(),
        }),
        startMockAcmeForManager
      ),
    }),
    assign({
      managed: ({ stateDir, acme }) =>
        pipe(
          () => ({
            domains: ["managed.example"],
            contact: ["ops@managed.example", "mailto:sec@managed.example"],
            stateDir,
            directoryUrl: acme.directoryUrl,
            pollIntervalMs: 1,
            httpPort: 0,
            renewBeforeDays: 30,
            checkIntervalMs: 15,
          }),
          manageCertificate,
          tap((m) => context.after(() => m.stop()))
        )(),
    }),
    tap(({ managed }) => assert.ok(managed.httpServer)),
    tap(
      ({ runtime, managed }) =>
        (runtime.challengePort = managed.httpServer.address().port)
    ),
    tap(({ managed }) =>
      assert.match(managed.key, /^-----BEGIN PRIVATE KEY-----/)
    ),
    tap(({ managed }) =>
      assert.match(managed.cert, /^-----BEGIN CERTIFICATE-----/)
    ),
    tap(({ acme }) =>
      assert.deepEqual([...acme.accounts.values()][0].contact, [
        "mailto:ops@managed.example",
        "mailto:sec@managed.example",
      ])
    ),
    tap(pipe(get("managed"), callProp("checkAndRenew"), assertEqual(false))),
    tap(({ stateDir, stalePem }) =>
      pipe(stateDir, joinIn("fullchain.pem"), writeUtf8(stalePem))
    ),
    tap(({ managed }) =>
      pipe([], (renewedEvents) =>
        pipe(
          () => managed.checkAndRenew((ctx) => renewedEvents.push(ctx)),
          tap(assertEqual(true)),
          tap(() => assert.equal(renewedEvents.length, 1)),
          tap(() => assert.equal(renewedEvents[0].key, managed.key)),
          tap(() =>
            assert.match(renewedEvents[0].cert, /^-----BEGIN CERTIFICATE-----/)
          )
        )()
      )
    ),
    tap(({ stateDir, stalePem, acme, managed }) =>
      pipe(
        () => ({ errors: [], origConsoleError: console.error }),
        tap(() => pipe(stateDir, joinIn("fullchain.pem"), writeUtf8(stalePem))),
        tap(pipe(() => true, acme.setFailNextOrder)),
        tap(
          ({ errors }) =>
            (console.error = (...args) => errors.push(args.join(" ")))
        ),
        tap(() => managed.startRenewal(() => undefined)),
        ({ errors, origConsoleError }) =>
          pipe(
            { errors },
            tryCatch(waitForErrors, () => undefined),
            tap(() => (console.error = origConsoleError)),
            () => managed.stop(),
            pipe(
              () => errors,
              some(callProp("includes", "ACME renewal failed:")),
              assert.ok
            )
          )
      )()
    ),
    tap(({ runtime }) => (runtime.challengePort = 0)),
    assign({
      managedCustom: ({ stateDir2, acme, customHookEvents }) =>
        pipe(
          () => ({
            domains: ["custom.example"],
            contact: ["mailto:custom@custom.example"],
            stateDir: stateDir2,
            directoryUrl: acme.directoryUrl,
            pollIntervalMs: 1,
            onChallenge: pipe(
              (info) => ["present", info.token],
              pushTo(customHookEvents)
            ),
            onChallengeCleanup: pipe(
              (info) => ["cleanup", info.token],
              pushTo(customHookEvents)
            ),
            checkIntervalMs: 15,
            onError: pipe(
              (err) => ["err", err.message],
              pushTo(customHookEvents)
            ),
          }),
          manageCertificate,
          tap((m) => context.after(() => m.stop()))
        )(),
    }),
    tap(({ managedCustom }) => assert.equal(managedCustom.httpServer, null)),
    tap(({ customHookEvents }) =>
      assert.equal(customHookEvents[0][0], "present")
    ),
    tap(({ customHookEvents }) =>
      assert.equal(customHookEvents[1][0], "cleanup")
    ),
    tap(({ managedCustom }) => managedCustom.stop()),
    assign({
      managedDefaultPort0: ({ stateDir3, acme }) =>
        pipe(
          () => ({
            domains: ["http01.example"],
            contact: ["http01@http01.example"],
            stateDir: stateDir3,
            directoryUrl: acme.directoryUrl,
            pollIntervalMs: 1,
            httpPort: 0,
          }),
          manageCertificate,
          tap((m) => context.after(() => m.stop()))
        )(),
    }),
    tap(
      ({ runtime, managedDefaultPort0 }) =>
        (runtime.challengePort = managedDefaultPort0.httpServer.address().port)
    ),
    tap(({ acme }) => (acme.presentedTokens.length = 0)),
    tap(({ stateDir3, stalePem }) =>
      pipe(stateDir3, joinIn("fullchain.pem"), writeUtf8(stalePem))
    ),
    tap(({ managedDefaultPort0, acme }) =>
      pipe(
        () => managedDefaultPort0.checkAndRenew(),
        tap(assertEqual(true)),
        tap(() => assert.equal(acme.presentedTokens.length, 1)),
        tap(
          pipe(
            () =>
              acme.presentedTokens[0].served.startsWith(
                `${acme.presentedTokens[0].token}.`
              ),
            assert.ok
          )
        ),
        () => managedDefaultPort0.stop()
      )()
    )
  )());
