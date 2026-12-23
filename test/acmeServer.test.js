import assert from "node:assert/strict";
import { generateKeyPairSync, sign, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { createServer as createHttpServer } from "node:http";
import { test } from "node:test";
import {
  all,
  append,
  assign,
  callProp,
  eq,
  get,
  gt,
  identity,
  isString,
  map,
  pipe,
  prepend,
  size,
  switchCase,
  tap,
  when,
} from "riocuru";
import {
  createAcmeClient,
  createAcmeServer,
  createCsr,
  generateAccountKey,
  generateDomainKey,
  publicJwkOf,
  signJws,
  startChallengeHttpServer,
  startChallengeHttpServer as startHttpResponder,
  toBase64Url,
} from "../index.js";
import { closeHttpServer } from "./helpers.js";

const fetchUrl = (url) => globalThis.fetch(url);
const fetchWith = (init) => (url) => globalThis.fetch(url, init);
const waitFor = (event) => (emitter) => once(emitter, event);
const registerAfter = (context) => (fn) => context.after(fn);
const pushTo = (arr) => (item) => arr.push(item);
const createAccountWith = (client) => (opts) => client.createAccount(opts);

const rawPost = (url) =>
  pipe(switchCase(isString, identity, JSON.stringify), (serialized) =>
    globalThis.fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/jose+json" },
      body: serialized,
    })
  );

const getFreshNonce = pipe(
  fetchUrl,
  callProp("json"),
  assign({
    nonce: pipe(
      get("newNonce"),
      fetchWith({ method: "GET" }),
      (res) => res.headers.get("replay-nonce")
    ),
  })
);

const craftRawJws = ({ header, payload = "e30", signature = "AAAA" }) => ({
  protected: toBase64Url(JSON.stringify(header)),
  payload,
  signature,
});

const encodeTlv = ({ tag, content }) =>
  pipe(
    content,
    size,
    switchCase(
      gt(0x80),
      pipe((len) => [Buffer.from([tag, len]), content], Buffer.concat),
      pipe(
        callProp("toString", 16),
        when(
          eq((hex) => hex.length % 2, 1),
          prepend("0")
        ),
        (hex) => Buffer.from(hex, "hex"),
        (lenBytes) => [
          Buffer.from([tag, 0x80 | lenBytes.length]),
          lenBytes,
          content,
        ],
        Buffer.concat
      )
    )
  );

const checkProblemPost = ({ url, body, expectedStatus, expectedType }) =>
  pipe(
    body,
    rawPost(url),
    tap(
      when(
        () => expectedStatus,
        (res) => assert.equal(res.status, expectedStatus)
      )
    ),
    callProp("json"),
    tap(
      when(
        () => expectedType,
        (problem) => assert.equal(problem.type, expectedType)
      )
    )
  );

test("createAcmeServer covers defaults, GET /new-nonce, 404 routes, and unexpected errors", (context) =>
  pipe(
    createAcmeServer,
    tap((server) => context.after(() => server.close())),
    tap(pipe(get("port"), Number.isInteger, assert.ok)),
    tap(pipe((server) => gt(server.port, 0)(), assert.ok)),
    tap(
      pipe(
        (server) => server.caCertPem.includes("BEGIN CERTIFICATE"),
        assert.ok
      )
    ),
    tap(
      pipe(
        get("url"),
        append("/new-nonce"),
        fetchWith({ method: "GET" }),
        tap((res) => assert.equal(res.status, 200)),
        tap(pipe((res) => res.headers.get("replay-nonce"), assert.ok))
      )
    ),
    tap(
      pipe(
        get("url"),
        append("/does-not-exist"),
        fetchUrl,
        tap((res) => assert.equal(res.status, 404)),
        callProp("json"),
        (problem) =>
          assert.equal(problem.type, "urn:ietf:params:acme:error:malformed")
      )
    ),
    pipe(
      get("url"),
      append("//["),
      fetchUrl,
      tap((res) => assert.equal(res.status, 500)),
      callProp("json"),
      (problem) =>
        assert.equal(problem.type, "urn:ietf:params:acme:error:serverInternal")
    )
  )());

test("createAcmeServer validates JWS envelopes, headers, keys, nonces, and signatures", (context) =>
  pipe(
    createAcmeServer,
    tap((server) => context.after(() => server.close())),
    all({
      acmeServer: identity,
      key: generateAccountKey,
      rsaKey: () => generateKeyPairSync("rsa", { modulusLength: 3072 }),
    }),
    assign({ fresh: pipe(get("acmeServer.directoryUrl"), getFreshNonce) }),
    tap(({ fresh }) =>
      pipe(
        [
          ["{not-json", 400, undefined],
          [{ hello: "world" }, 400, undefined],
          [{ protected: "!!!", payload: "", signature: "abc" }, 400, undefined],
        ],
        map.series(([body, expectedStatus, expectedType]) =>
          pipe(
            () => ({
              url: fresh.newAccount,
              body,
              expectedStatus,
              expectedType,
            }),
            checkProblemPost
          )()
        )
      )
    ),
    tap(({ fresh, key }) =>
      pipe(
        all({
          url: () => fresh.newAccount,
          body: pipe(
            () => ({
              payload: { termsOfServiceAgreed: true },
              url: fresh.newAccount,
              nonce: "nonexistent-nonce",
              accountKey: key,
            }),
            signJws
          ),
          expectedStatus: 400,
          expectedType: "urn:ietf:params:acme:error:badNonce",
        }),
        checkProblemPost
      )()
    ),
    tap(({ acmeServer, fresh, key }) =>
      pipe(
        all({
          url: () => fresh.newAccount,
          body: pipe(
            () => ({
              payload: { termsOfServiceAgreed: true },
              url: `${acmeServer.url}/other`,
              nonce: fresh.nonce,
              accountKey: key,
            }),
            signJws
          ),
          expectedStatus: 400,
          expectedType: "urn:ietf:params:acme:error:unauthorized",
        }),
        checkProblemPost
      )()
    ),
    tap(({ acmeServer, key }) =>
      pipe(
        [
          [
            ({ nonce, url }) =>
              craftRawJws({
                header: { alg: "HS256", nonce, url, jwk: publicJwkOf(key) },
              }),
            "urn:ietf:params:acme:error:badSignatureAlgorithm",
          ],
          [
            ({ nonce, url }) =>
              craftRawJws({
                header: {
                  alg: "ES384",
                  nonce,
                  url,
                  kid: `${acmeServer.url}/acct/1`,
                  jwk: publicJwkOf(key),
                },
              }),
            "urn:ietf:params:acme:error:malformed",
          ],
          [
            ({ nonce, url }) =>
              craftRawJws({ header: { alg: "ES384", nonce, url } }),
            "urn:ietf:params:acme:error:malformed",
          ],
          [
            ({ nonce, url }) =>
              craftRawJws({
                header: {
                  alg: "ES384",
                  nonce,
                  url,
                  kid: `${acmeServer.url}/acct/999`,
                },
              }),
            "urn:ietf:params:acme:error:accountDoesNotExist",
          ],
          [
            ({ nonce, url }) =>
              craftRawJws({
                header: {
                  alg: "ES384",
                  nonce,
                  url,
                  jwk: { kty: "EC", crv: "NOPE" },
                },
              }),
            "urn:ietf:params:acme:error:badPublicKey",
          ],
          [
            ({ nonce, url }) => ({
              ...signJws({
                payload: { termsOfServiceAgreed: true },
                url,
                nonce,
                accountKey: key,
              }),
              signature: "AAAA",
            }),
            "urn:ietf:params:acme:error:malformed",
          ],
        ],
        map.series(([buildBody, expectedType]) =>
          pipe(
            acmeServer,
            get("directoryUrl"),
            getFreshNonce,
            ({ newAccount, nonce }) => ({
              url: newAccount,
              body: buildBody({ nonce, url: newAccount }),
              expectedStatus: 400,
              expectedType,
            }),
            checkProblemPost
          )
        )
      )
    ),
    ({ acmeServer, rsaKey }) =>
      pipe(
        acmeServer,
        get("directoryUrl"),
        getFreshNonce,
        ({ newAccount, nonce }) =>
          pipe(
            all({
              prot: pipe(
                all({
                  alg: "RS256",
                  nonce,
                  url: newAccount,
                  jwk: () => publicJwkOf(rsaKey),
                }),
                JSON.stringify,
                toBase64Url
              ),
              badPayload: pipe(() => "{invalid-json", toBase64Url),
            }),
            ({ prot, badPayload }) => ({
              url: newAccount,
              body: {
                protected: prot,
                payload: badPayload,
                signature: toBase64Url(
                  sign(
                    "sha256",
                    Buffer.from(`${prot}.${badPayload}`),
                    rsaKey.privateKey
                  )
                ),
              },
              expectedStatus: 400,
              expectedType: "urn:ietf:params:acme:error:malformed",
            }),
            checkProblemPost
          )()
      )
  )());

const createResponderServer = ({ context, modeRef }) =>
  pipe(
    modeRef,
    createServerResponder,
    tap(callProp("listen", 0, "127.0.0.1")),
    tap(waitFor("listening")),
    tap(pipe(closeHttpServer, registerAfter(context)))
  );

const createServerResponder = (modeRef) =>
  createHttpServer((_req, res) =>
    pipe(
      modeRef,
      switchCase(
        eq(get("mode"), "wrong"),
        () =>
          pipe(
            res,
            tap(callProp("writeHead", 200, { "Content-Type": "text/plain" })),
            tap(callProp("end", "wrong-token-value"))
          ),
        () =>
          pipe(
            res,
            tap(callProp("writeHead", 500)),
            tap(callProp("end", "error"))
          )
      )
    )
  );

test("createAcmeServer handles account, order, HTTP-01 failure, CSR, POST-as-GET, and revocation errors", (context) =>
  pipe(
    all({
      modeRef: () => ({ mode: "wrong" }),
      key: generateAccountKey,
      key2: generateAccountKey,
      longDomain: () => `${"a".repeat(60)}.longdomain.example`,
    }),
    assign({
      httpServer: pipe(
        all({ context, modeRef: get("modeRef") }),
        createResponderServer
      ),
    }),
    assign({
      acmeServer: pipe(
        get("httpServer"),
        callProp("address"),
        ({ port }) => ({ httpPort: port }),
        createAcmeServer,
        tap((s) => context.after(() => s.close()))
      ),
    }),
    assign({
      client: pipe(
        all({
          directoryUrl: get("acmeServer.directoryUrl"),
          pollIntervalMs: 1,
        }),
        createAcmeClient
      ),
    }),
    tap(({ client, key }) =>
      assert.rejects(
        () =>
          client.createAccount({ accountKey: key, onlyReturnExisting: true }),
        eq(get("type"), "urn:ietf:params:acme:error:accountDoesNotExist")
      )
    ),
    assign({
      created: ({ client, key }) =>
        client.createAccount({ accountKey: key, termsOfServiceAgreed: true }),
    }),
    tap(({ created }) => assert.deepEqual(created.account.contact, [])),
    tap(({ client, key, created }) =>
      pipe(
        { accountKey: key, onlyReturnExisting: true },
        createAccountWith(client),
        (existing) => assert.equal(existing.url, created.url)
      )
    ),
    tap(({ acmeServer, key, created }) =>
      pipe(
        [
          [
            get("newAccount"),
            ({ url, nonce }) =>
              signJws({
                payload: {},
                url,
                nonce,
                accountKey: key,
                accountUrl: created.url,
              }),
            400,
          ],
          [
            get("newOrder"),
            ({ url, nonce }) =>
              signJws({
                payload: { identifiers: [{ type: "dns", value: "a.example" }] },
                url,
                nonce,
                accountKey: key,
              }),
            400,
          ],
          [
            get("newOrder"),
            ({ url, nonce }) =>
              signJws({
                payload: { identifiers: [] },
                url,
                nonce,
                accountKey: key,
                accountUrl: created.url,
              }),
            400,
          ],
          [
            () => `${acmeServer.url}/unknown-post`,
            ({ url, nonce }) =>
              signJws({
                payload: "",
                url,
                nonce,
                accountKey: key,
                accountUrl: created.url,
              }),
            404,
          ],
        ],
        map.series(([urlOf, buildBody, expectedStatus]) =>
          pipe(acmeServer, get("directoryUrl"), getFreshNonce, (dir) =>
            pipe(
              dir,
              urlOf,
              (url) => ({
                url,
                body: buildBody({ url, nonce: dir.nonce }),
                expectedStatus,
              }),
              checkProblemPost
            )
          )
        )
      )
    ),
    assign({
      orderRes: ({ client, key, created }) =>
        client.createOrder({
          accountKey: key,
          accountUrl: created.url,
          domains: ["fail.example"],
        }),
    }),
    assign({
      authz: ({ client, key, created, orderRes }) =>
        client.getAuthorization({
          accountKey: key,
          accountUrl: created.url,
          authzUrl: orderRes.order.authorizations[0],
        }),
    }),
    tap(({ acmeServer, key, created, orderRes }) =>
      pipe(
        acmeServer,
        get("directoryUrl"),
        getFreshNonce,
        ({ nonce }) => ({
          url: orderRes.order.authorizations[0],
          body: signJws({
            payload: { x: 1 },
            url: orderRes.order.authorizations[0],
            nonce,
            accountKey: key,
            accountUrl: created.url,
          }),
          expectedStatus: 400,
        }),
        checkProblemPost
      )
    ),
    tap(({ client, key, created, orderRes }) =>
      assert.rejects(
        () =>
          client.finalizeOrder({
            accountKey: key,
            accountUrl: created.url,
            finalizeUrl: orderRes.order.finalize,
            csr: "AAAA",
          }),
        eq(get("type"), "urn:ietf:params:acme:error:orderNotReady")
      )
    ),
    tap(({ client, key, created, authz }) =>
      pipe(
        () => ({
          accountKey: key,
          accountUrl: created.url,
          challengeUrl: authz.challenges[0].url,
        }),
        client.triggerChallenge,
        tap((failed) => assert.equal(failed.status, "invalid")),
        tap((failed) =>
          assert.match(failed.error.detail, /Wrong HTTP-01 response body/)
        )
      )()
    ),
    tap(({ key }) =>
      pipe(
        () => new Map(),
        all({
          challenges: identity,
          realChallengeServer: pipe(
            startChallengeHttpServer({ port: 0 }),
            tap(pipe(closeHttpServer, registerAfter(context)))
          ),
        }),
        assign({
          multiAcme: pipe(
            get("realChallengeServer"),
            callProp("address"),
            ({ port }) => ({ httpPort: port }),
            createAcmeServer,
            tap((s) => context.after(() => s.close()))
          ),
        }),
        assign({
          multiClient: pipe(
            all({
              directoryUrl: get("multiAcme.directoryUrl"),
              pollIntervalMs: 1,
            }),
            createAcmeClient
          ),
        }),
        assign({
          multiAcct: ({ multiClient }) =>
            multiClient.createAccount({
              accountKey: key,
              termsOfServiceAgreed: true,
            }),
        }),
        assign({
          multiOrder: ({ multiClient, multiAcct }) =>
            multiClient.createOrder({
              accountKey: key,
              accountUrl: multiAcct.url,
              domains: ["ok1.example", "fail2.example"],
            }),
        }),
        assign({
          a1: ({ multiClient, multiAcct, multiOrder }) =>
            multiClient.getAuthorization({
              accountKey: key,
              accountUrl: multiAcct.url,
              authzUrl: multiOrder.order.authorizations[0],
            }),
          a2: ({ multiClient, multiAcct, multiOrder }) =>
            multiClient.getAuthorization({
              accountKey: key,
              accountUrl: multiAcct.url,
              authzUrl: multiOrder.order.authorizations[1],
            }),
        }),
        tap(({ challenges, a1 }) =>
          challenges.set(
            a1.challenges[0].token,
            a1.challenges[0].keyAuthorization
          )
        ),
        tap(({ multiClient, multiAcct, a1 }) =>
          pipe(
            () => ({
              accountKey: key,
              accountUrl: multiAcct.url,
              challengeUrl: a1.challenges[0].url,
            }),
            multiClient.triggerChallenge,
            (res) => assert.equal(res.status, "valid")
          )()
        ),
        tap(({ realChallengeServer }) =>
          closeHttpServer(realChallengeServer)()
        ),
        tap(({ multiClient, multiAcct, a2 }) =>
          pipe(
            () => ({
              accountKey: key,
              accountUrl: multiAcct.url,
              challengeUrl: a2.challenges[0].url,
            }),
            multiClient.triggerChallenge,
            tap((res) => assert.equal(res.status, "invalid")),
            tap((res) =>
              assert.match(res.error.detail, /HTTP-01 request failed/)
            )
          )()
        )
      )()
    ),
    tap(({ modeRef }) => (modeRef.mode = "500")),
    tap(({ client, key, created }) =>
      pipe(
        () => ({
          accountKey: key,
          accountUrl: created.url,
          domains: ["status500.example"],
        }),
        client.createOrder,
        ({ order }) => ({
          accountKey: key,
          accountUrl: created.url,
          authzUrl: order.authorizations[0],
        }),
        client.getAuthorization,
        (authz500) => ({
          accountKey: key,
          accountUrl: created.url,
          challengeUrl: authz500.challenges[0].url,
        }),
        client.triggerChallenge,
        tap((res) => assert.equal(res.status, "invalid")),
        tap((res) => assert.match(res.error.detail, /HTTP 500/))
      )()
    ),
    ({ key, key2, longDomain }) =>
      pipe(
        () => new Map(),
        all({
          challengesReady: identity,
          readyChallengeServer: pipe(
            startHttpResponder({ port: 0 }),
            tap(pipe(closeHttpServer, registerAfter(context)))
          ),
        }),
        assign({
          readyAcme: pipe(
            get("readyChallengeServer"),
            callProp("address"),
            ({ port }) => ({ httpPort: port }),
            createAcmeServer,
            tap((s) => context.after(() => s.close()))
          ),
        }),
        assign({
          readyClient: pipe(
            all({
              directoryUrl: get("readyAcme.directoryUrl"),
              pollIntervalMs: 1,
            }),
            createAcmeClient
          ),
        }),
        assign({
          readyAcct: ({ readyClient }) =>
            readyClient.createAccount({
              accountKey: key,
              termsOfServiceAgreed: true,
            }),
        }),
        assign({
          readyOrder: ({ readyClient, readyAcct }) =>
            readyClient.createOrder({
              accountKey: key,
              accountUrl: readyAcct.url,
              domains: [longDomain],
            }),
        }),
        assign({
          readyAuthz: ({ readyClient, readyAcct, readyOrder }) =>
            readyClient.getAuthorization({
              accountKey: key,
              accountUrl: readyAcct.url,
              authzUrl: readyOrder.order.authorizations[0],
            }),
        }),
        tap(({ challengesReady, readyAuthz }) =>
          challengesReady.set(
            readyAuthz.challenges[0].token,
            readyAuthz.challenges[0].keyAuthorization
          )
        ),
        tap(({ readyClient, readyAcct, readyAuthz }) =>
          pipe(
            () => ({
              accountKey: key,
              accountUrl: readyAcct.url,
              challengeUrl: readyAuthz.challenges[0].url,
            }),
            readyClient.triggerChallenge,
            (res) => assert.equal(res.status, "valid")
          )()
        ),
        tap(({ readyClient, readyAcct, readyOrder }) =>
          pipe(
            () => [
              123,
              toBase64Url(Buffer.from([0x30])),
              toBase64Url(Buffer.from([0x30, 0x80])),
              toBase64Url(Buffer.from([0x30, 0x82, 0x00])),
              toBase64Url(Buffer.from([0x30, 0x10, 0x02, 0x01, 0x00])),
              toBase64Url(Buffer.from([0x04, 0x01, 0x00])),
              toBase64Url(
                encodeTlv({
                  tag: 0x30,
                  content: encodeTlv({
                    tag: 0x30,
                    content: Buffer.concat([
                      encodeTlv({ tag: 0x02, content: Buffer.from([0x00]) }),
                      encodeTlv({ tag: 0x30, content: Buffer.alloc(0) }),
                      encodeTlv({
                        tag: 0x30,
                        content: Buffer.from([0x05, 0x00]),
                      }),
                    ]),
                  }),
                })
              ),
            ],
            map.series((badCsr) =>
              assert.rejects(
                () =>
                  readyClient.finalizeOrder({
                    accountKey: key,
                    accountUrl: readyAcct.url,
                    finalizeUrl: readyOrder.order.finalize,
                    csr: badCsr,
                  }),
                eq(get("type"), "urn:ietf:params:acme:error:badCSR")
              )
            )
          )()
        ),
        assign({
          domainKey: pipe(
            () => ({ type: "ec", namedCurve: "P-384" }),
            generateDomainKey
          ),
        }),
        assign({
          csr: pipe(
            ({ domainKey }) => ({ domains: [longDomain], domainKey }),
            createCsr
          ),
        }),
        assign({
          finalized: ({ readyClient, readyAcct, readyOrder, csr }) =>
            readyClient.finalizeOrder({
              accountKey: key,
              accountUrl: readyAcct.url,
              finalizeUrl: readyOrder.order.finalize,
              csr: csr.base64url,
            }),
        }),
        assign({
          certPem: ({ readyClient, readyAcct, finalized }) =>
            readyClient.downloadCertificate({
              accountKey: key,
              accountUrl: readyAcct.url,
              certificateUrl: finalized.certificate,
            }),
        }),
        tap(({ certPem }) =>
          pipe(
            () => new X509Certificate(certPem),
            tap((parsed) => assert.equal(parsed.subject, "")),
            tap((parsed) =>
              assert.equal(parsed.checkHost(longDomain), longDomain)
            )
          )()
        ),
        tap(({ readyAcme, readyAcct }) =>
          pipe(
            readyAcme,
            get("directoryUrl"),
            getFreshNonce,
            ({ revokeCert, nonce }) => ({
              url: revokeCert,
              body: signJws({
                payload: {
                  certificate: toBase64Url(Buffer.from("unknown-der")),
                },
                url: revokeCert,
                nonce,
                accountKey: key,
                accountUrl: readyAcct.url,
              }),
              expectedStatus: 404,
            }),
            checkProblemPost
          )
        ),
        tap(({ readyClient, certPem }) =>
          assert.rejects(
            () =>
              readyClient.revokeCertificate({
                accountKey: key2,
                certificatePem: certPem,
              }),
            eq(get("type"), "urn:ietf:params:acme:error:unauthorized")
          )
        ),
        tap(({ readyClient, readyAcct, certPem }) =>
          readyClient.revokeCertificate({
            accountKey: key,
            accountUrl: readyAcct.url,
            certificatePem: certPem,
          })
        ),
        ({ readyClient, readyAcct, certPem }) =>
          assert.rejects(
            () =>
              readyClient.revokeCertificate({
                accountKey: key,
                accountUrl: readyAcct.url,
                certificatePem: certPem,
              }),
            eq(get("type"), "urn:ietf:params:acme:error:alreadyRevoked")
          )
      )()
  )());

test("createAcmeServer enforces account ownership across orders, authzs, challenges, finalize, certs, and revoke", (context) =>
  pipe(
    () => new Map(),
    all({
      challenges: identity,
      httpServer: pipe(
        startChallengeHttpServer({ port: 0 }),
        tap(pipe(closeHttpServer, registerAfter(context)))
      ),
    }),
    assign({
      acme: pipe(
        get("httpServer"),
        callProp("address"),
        ({ port }) => ({ httpPort: port }),
        createAcmeServer,
        tap((s) => context.after(() => s.close()))
      ),
    }),
    assign({
      client: pipe(
        all({
          directoryUrl: get("acme.directoryUrl"),
          pollIntervalMs: 1,
        }),
        createAcmeClient
      ),
      keyA: generateAccountKey,
      keyB: generateAccountKey,
    }),
    assign({
      acctA: ({ client, keyA }) =>
        client.createAccount({ accountKey: keyA, termsOfServiceAgreed: true }),
      acctB: ({ client, keyB }) =>
        client.createAccount({ accountKey: keyB, termsOfServiceAgreed: true }),
    }),
    assign({
      orderA: ({ client, keyA, acctA }) =>
        client.createOrder({
          accountKey: keyA,
          accountUrl: acctA.url,
          domains: ["owner.example"],
        }),
    }),
    assign({
      authzA: ({ client, keyA, acctA, orderA }) =>
        client.getAuthorization({
          accountKey: keyA,
          accountUrl: acctA.url,
          authzUrl: orderA.order.authorizations[0],
        }),
    }),
    // Account B cannot read Account A's order or authz, nor trigger Account A's challenge
    tap(({ client, keyB, acctB, orderA }) =>
      assert.rejects(
        () =>
          client.getOrder({
            accountKey: keyB,
            accountUrl: acctB.url,
            orderUrl: orderA.url,
          }),
        eq(get("type"), "urn:ietf:params:acme:error:unauthorized")
      )
    ),
    tap(({ client, keyB, acctB, orderA }) =>
      assert.rejects(
        () =>
          client.getAuthorization({
            accountKey: keyB,
            accountUrl: acctB.url,
            authzUrl: orderA.order.authorizations[0],
          }),
        eq(get("type"), "urn:ietf:params:acme:error:unauthorized")
      )
    ),
    tap(({ client, keyB, acctB, authzA }) =>
      assert.rejects(
        () =>
          client.triggerChallenge({
            accountKey: keyB,
            accountUrl: acctB.url,
            challengeUrl: authzA.challenges[0].url,
          }),
        eq(get("type"), "urn:ietf:params:acme:error:unauthorized")
      )
    ),
    // Account A solves the challenge so the order becomes ready
    tap(({ challenges, authzA }) =>
      challenges.set(
        authzA.challenges[0].token,
        authzA.challenges[0].keyAuthorization
      )
    ),
    tap(({ client, keyA, acctA, authzA }) =>
      pipe(
        () => ({
          accountKey: keyA,
          accountUrl: acctA.url,
          challengeUrl: authzA.challenges[0].url,
        }),
        client.triggerChallenge,
        (res) => assert.equal(res.status, "valid")
      )()
    ),
    // Removing token must not downgrade an already-valid challenge when re-triggered
    tap(({ challenges, authzA }) =>
      challenges.delete(authzA.challenges[0].token)
    ),
    tap(({ client, keyA, acctA, authzA }) =>
      pipe(
        () => ({
          accountKey: keyA,
          accountUrl: acctA.url,
          challengeUrl: authzA.challenges[0].url,
        }),
        client.triggerChallenge,
        (res) => assert.equal(res.status, "valid")
      )()
    ),
    assign({
      domainKey: pipe(
        () => ({ type: "ec", namedCurve: "P-384" }),
        generateDomainKey
      ),
    }),
    assign({
      csr: pipe(
        ({ domainKey }) => ({ domains: ["owner.example"], domainKey }),
        createCsr
      ),
    }),
    // Account B cannot finalize Account A's order
    tap(({ client, keyB, acctB, orderA, csr }) =>
      assert.rejects(
        () =>
          client.finalizeOrder({
            accountKey: keyB,
            accountUrl: acctB.url,
            finalizeUrl: orderA.order.finalize,
            csr: csr.base64url,
          }),
        eq(get("type"), "urn:ietf:params:acme:error:unauthorized")
      )
    ),
    // Account A finalizes the order and obtains the certificate
    assign({
      finalized: ({ client, keyA, acctA, orderA, csr }) =>
        client.finalizeOrder({
          accountKey: keyA,
          accountUrl: acctA.url,
          finalizeUrl: orderA.order.finalize,
          csr: csr.base64url,
        }),
    }),
    assign({
      certPem: ({ client, keyA, acctA, finalized }) =>
        client.downloadCertificate({
          accountKey: keyA,
          accountUrl: acctA.url,
          certificateUrl: finalized.certificate,
        }),
    }),
    // Account B cannot download or revoke Account A's certificate via kid
    tap(({ client, keyB, acctB, finalized }) =>
      assert.rejects(
        () =>
          client.downloadCertificate({
            accountKey: keyB,
            accountUrl: acctB.url,
            certificateUrl: finalized.certificate,
          }),
        eq(get("type"), "urn:ietf:params:acme:error:unauthorized")
      )
    ),
    ({ client, keyB, acctB, certPem }) =>
      assert.rejects(
        () =>
          client.revokeCertificate({
            accountKey: keyB,
            accountUrl: acctB.url,
            certificatePem: certPem,
          }),
        eq(get("type"), "urn:ietf:params:acme:error:unauthorized")
      )
  )());

test("createAcmeServer validates JWK/alg compatibility, private JWK fields, order identifiers, newAccount payload, and IPv6 httpHost", (context) =>
  pipe(
    { requestedUrls: [] },
    assign({
      acme: ({ requestedUrls }) =>
        pipe(
          () => ({
            httpHost: "::1",
            httpPort: 5002,
            fetch: pipe(
              tap(pushTo(requestedUrls)),
              () => ({
                status: 500,
                text: pipe(() => "stop", Promise.resolve.bind(Promise)),
              })
            ),
          }),
          createAcmeServer,
          tap((s) => context.after(() => s.close()))
        )(),
      key: generateAccountKey,
      rsaKey: () => generateKeyPairSync("rsa", { modulusLength: 3072 }),
      p256Key: () => generateKeyPairSync("ec", { namedCurve: "P-256" }),
    }),
    assign({
      client: pipe(
        all({
          directoryUrl: get("acme.directoryUrl"),
          pollIntervalMs: 1,
        }),
        createAcmeClient
      ),
    }),
    assign({
      acct: ({ client, key }) =>
        client.createAccount({ accountKey: key, termsOfServiceAgreed: true }),
    }),
    // Non-object & private JWK rejected in header.jwk
    tap(
      pipe(
        get("acme.directoryUrl"),
        getFreshNonce,
        ({ newAccount, nonce }) => ({
          url: newAccount,
          body: craftRawJws({
            header: {
              alg: "ES384",
              nonce,
              url: newAccount,
              jwk: "not-a-jwk",
            },
          }),
          expectedStatus: 400,
          expectedType: "urn:ietf:params:acme:error:badPublicKey",
        }),
        checkProblemPost
      )
    ),
    tap(({ acme, key }) =>
      pipe(acme, get("directoryUrl"), getFreshNonce, ({ newAccount, nonce }) =>
        pipe(
          all({
            header: () => ({
              alg: "ES384",
              nonce,
              url: newAccount,
              jwk: key.privateKey.export({ format: "jwk" }),
            }),
            payload: pipe(
              () => ({ termsOfServiceAgreed: true }),
              JSON.stringify,
              toBase64Url
            ),
          }),
          ({ header, payload }) => ({
            protected: toBase64Url(JSON.stringify(header)),
            payload,
          }),
          assign({
            signature: ({ protected: prot, payload }) =>
              sign("sha384", Buffer.from(`${prot}.${payload}`), {
                key: key.privateKey,
                dsaEncoding: "ieee-p1363",
              }).toString("base64url"),
          }),
          (body) => ({
            url: newAccount,
            body,
            expectedStatus: 400,
            expectedType: "urn:ietf:params:acme:error:badPublicKey",
          }),
          checkProblemPost
        )()
      )
    ),
    // Mismatched alg/key: ES384 with RSA key, and ES384 with phased-out P-256 EC key
    tap(({ acme, rsaKey, p256Key }) =>
      pipe(
        () => [
          {
            jwk: rsaKey.publicKey.export({ format: "jwk" }),
            signKey: rsaKey.privateKey,
          },
          {
            jwk: p256Key.publicKey.export({ format: "jwk" }),
            signKey: { key: p256Key.privateKey, dsaEncoding: "ieee-p1363" },
          },
        ],
        map.series(({ jwk, signKey }) =>
          pipe(
            acme,
            get("directoryUrl"),
            getFreshNonce,
            ({ newAccount, nonce }) =>
              pipe(
                all({
                  protected: pipe(
                    () => ({
                      alg: "ES384",
                      nonce,
                      url: newAccount,
                      jwk,
                    }),
                    JSON.stringify,
                    toBase64Url
                  ),
                  payload: pipe(
                    () => ({ termsOfServiceAgreed: true }),
                    JSON.stringify,
                    toBase64Url
                  ),
                }),
                assign({
                  signature: ({ protected: prot, payload }) =>
                    sign(
                      "sha384",
                      Buffer.from(`${prot}.${payload}`),
                      signKey
                    ).toString("base64url"),
                }),
                (body) => ({
                  url: newAccount,
                  body,
                  expectedStatus: 400,
                  expectedType: "urn:ietf:params:acme:error:badPublicKey",
                }),
                checkProblemPost
              )()
          )
        )
      )()
    ),
    // POST-as-GET empty payload rejected on /new-account
    tap(({ acme, key }) =>
      pipe(
        acme,
        get("directoryUrl"),
        getFreshNonce,
        ({ newAccount, nonce }) => ({
          url: newAccount,
          body: signJws({
            payload: "",
            url: newAccount,
            nonce,
            accountKey: key,
          }),
          expectedStatus: 400,
          expectedType: "urn:ietf:params:acme:error:malformed",
        }),
        checkProblemPost
      )
    ),
    // Invalid order identifiers rejected cleanly with unsupportedIdentifier
    tap(({ acme, key, acct }) =>
      pipe(
        [
          ["bad"],
          [{ type: "ip", value: "127.0.0.1" }],
          [{ type: "dns", value: 123 }],
          [{ type: "dns", value: "" }],
        ],
        map.series((identifiers) =>
          pipe(
            acme,
            get("directoryUrl"),
            getFreshNonce,
            ({ newOrder, nonce }) => ({
              url: newOrder,
              body: signJws({
                payload: { identifiers },
                url: newOrder,
                nonce,
                accountKey: key,
                accountUrl: acct.url,
              }),
              expectedStatus: 400,
              expectedType: "urn:ietf:params:acme:error:unsupportedIdentifier",
            }),
            checkProblemPost
          )
        )
      )
    ),
    // IPv6 httpHost is bracketed in HTTP-01 callback URL
    assign({
      order: ({ client, key, acct }) =>
        client.createOrder({
          accountKey: key,
          accountUrl: acct.url,
          domains: ["ipv6.example"],
        }),
    }),
    assign({
      authz: ({ client, key, acct, order }) =>
        client.getAuthorization({
          accountKey: key,
          accountUrl: acct.url,
          authzUrl: order.order.authorizations[0],
        }),
    }),
    tap(({ client, key, acct, authz, requestedUrls }) =>
      pipe(
        () => ({
          accountKey: key,
          accountUrl: acct.url,
          challengeUrl: authz.challenges[0].url,
        }),
        client.triggerChallenge,
        pipe(
          () =>
            requestedUrls[0].startsWith(
              "http://[::1]:5002/.well-known/acme-challenge/"
            ),
          assert.ok
        )
      )()
    )
  ));
