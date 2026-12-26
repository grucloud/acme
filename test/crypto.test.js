import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  verify,
} from "node:crypto";
import { test } from "node:test";
import {
  all,
  assign,
  callProp,
  get,
  identity,
  keys,
  map,
  pipe,
  tap,
} from "riocuru";
import {
  createCsr,
  dns01Value,
  generateAccountKey,
  generateDomainKey,
  jwkThumbprint,
  keyAuthorization,
  pemToLeafDerBase64Url,
  publicJwkOf,
  signJws,
  toBase64Url,
} from "../index.js";

const assertMatch = (pattern) => (value) => assert.match(value, pattern);
const assertDoesNotMatch = (pattern) => (value) =>
  assert.doesNotMatch(value, pattern);

const decodeJwsHeader = pipe(
  get("protected"),
  (b64) => Buffer.from(b64, "base64url").toString("utf8"),
  JSON.parse
);

const verifyOpensslCsr = (pem) =>
  execFileSync("openssl", ["req", "-noout", "-verify", "-text"], {
    input: pem,
    encoding: "utf8",
  });

const checkEcOrRsaCsr = (key) =>
  pipe(
    {
      domains: ["example.com", "www.example.com", "api.example.com"],
      domainKey: key,
    },
    createCsr,
    tap(
      pipe(
        (csr) => csr.pem.startsWith("-----BEGIN CERTIFICATE REQUEST-----\n"),
        assert.ok
      )
    ),
    tap(
      pipe(
        (csr) => csr.pem.endsWith("-----END CERTIFICATE REQUEST-----\n"),
        assert.ok
      )
    ),
    tap((csr) => assert.equal(csr.base64url, toBase64Url(csr.der))),
    get("pem"),
    verifyOpensslCsr,
    tap(assertMatch(/Subject: CN\s*=\s*example\.com/)),
    tap(
      assertMatch(
        /DNS:example\.com, DNS:www\.example\.com, DNS:api\.example\.com/
      )
    ),
    tap(() =>
      assert.equal(
        createPublicKey(key.privateKey).asymmetricKeyType,
        key.publicKey.asymmetricKeyType
      )
    )
  );

test("publicJwkOf exports canonical RFC 7638 keys for EC and RSA", () =>
  pipe(
    tap(() =>
      pipe(
        generateAccountKey,
        publicJwkOf,
        tap((ecJwk) => assert.deepEqual(keys(ecJwk), ["crv", "kty", "x", "y"])),
        tap((ecJwk) => assert.equal(ecJwk.kty, "EC")),
        tap((ecJwk) => assert.equal(ecJwk.crv, "P-384"))
      )()
    ),
    tap(() =>
      pipe(
        { type: "rsa", modulusLength: 3072 },
        generateDomainKey,
        publicJwkOf,
        tap((rsaJwk) => assert.deepEqual(keys(rsaJwk), ["e", "kty", "n"])),
        tap((rsaJwk) => assert.equal(rsaJwk.kty, "RSA"))
      )
    )
  )());

test("jwkThumbprint, keyAuthorization, and dns01Value compute RFC 8555 values", () =>
  pipe(
    generateAccountKey,
    all({ accountKey: identity, thumbprint: jwkThumbprint }),
    tap(({ accountKey, thumbprint }) =>
      assert.equal(
        thumbprint,
        createHash("sha256")
          .update(JSON.stringify(publicJwkOf(accountKey)))
          .digest("base64url")
      )
    ),
    assign({
      authz: pipe(
        all({ accountKey: get("accountKey"), token: "abc-123" }),
        keyAuthorization
      ),
    }),
    tap(({ authz, thumbprint }) =>
      assert.equal(authz, `abc-123.${thumbprint}`)
    ),
    assign({
      dns: pipe(
        all({ accountKey: get("accountKey"), token: "abc-123" }),
        dns01Value
      ),
    }),
    tap(({ dns, authz }) =>
      assert.equal(dns, createHash("sha256").update(authz).digest("base64url"))
    )
  )());

test("signJws produces valid ES384, RS256, and POST-as-GET signatures", () =>
  pipe(
    all({
      ecKey: generateAccountKey,
      rsaKey: pipe(
        () => ({ type: "rsa", modulusLength: 3072 }),
        generateDomainKey
      ),
    }),
    tap(({ ecKey }) =>
      pipe(
        () => ({
          payload: { termsOfServiceAgreed: true },
          url: "https://acme.example/new-account",
          nonce: "nonce-1",
          accountKey: ecKey,
        }),
        signJws,
        all({ jws: identity, header: decodeJwsHeader }),
        tap(({ header }) => assert.equal(header.alg, "ES384")),
        tap(({ header }) => assert.equal(header.nonce, "nonce-1")),
        tap(({ header }) =>
          assert.equal(header.url, "https://acme.example/new-account")
        ),
        tap(({ header }) => assert.deepEqual(header.jwk, publicJwkOf(ecKey))),
        tap(({ header }) => assert.equal(header.kid, undefined)),
        tap(({ jws }) =>
          assert.equal(
            verify(
              "sha384",
              Buffer.from(`${jws.protected}.${jws.payload}`),
              { key: ecKey.publicKey, dsaEncoding: "ieee-p1363" },
              Buffer.from(jws.signature, "base64url")
            ),
            true
          )
        )
      )()
    ),
    tap(({ ecKey }) =>
      pipe(
        () => ({
          payload: "",
          url: "https://acme.example/order/1",
          nonce: "nonce-2",
          accountKey: ecKey,
          accountUrl: "https://acme.example/acct/1",
        }),
        signJws,
        all({ postAsGet: identity, header: decodeJwsHeader }),
        tap(({ postAsGet }) => assert.equal(postAsGet.payload, "")),
        tap(({ header }) =>
          assert.equal(header.kid, "https://acme.example/acct/1")
        ),
        tap(({ header }) => assert.equal(header.jwk, undefined)),
        tap(({ postAsGet }) =>
          assert.equal(
            verify(
              "sha384",
              Buffer.from(`${postAsGet.protected}.${postAsGet.payload}`),
              { key: ecKey.publicKey, dsaEncoding: "ieee-p1363" },
              Buffer.from(postAsGet.signature, "base64url")
            ),
            true
          )
        )
      )()
    ),
    tap(({ rsaKey }) =>
      pipe(
        () => ({
          payload: { ok: true },
          url: "https://acme.example/new-order",
          nonce: "nonce-3",
          accountKey: rsaKey,
        }),
        signJws,
        all({ rsaJws: identity, header: decodeJwsHeader }),
        tap(({ header }) => assert.equal(header.alg, "RS256")),
        tap(({ rsaJws }) =>
          assert.equal(
            verify(
              "sha256",
              Buffer.from(`${rsaJws.protected}.${rsaJws.payload}`),
              rsaKey.publicKey,
              Buffer.from(rsaJws.signature, "base64url")
            ),
            true
          )
        )
      )()
    )
  )());

test("createCsr encodes valid PKCS#10 EC and RSA CSRs verified by openssl", () =>
  pipe(
    all([
      () => generateDomainKey({ type: "ec", namedCurve: "P-384" }),
      () => generateDomainKey({ type: "rsa", modulusLength: 3072 }),
    ]),
    map.series(checkEcOrRsaCsr)
  )());

test("createCsr rejects when no domains are supplied", () =>
  pipe(generateDomainKey, (key) =>
    assert.rejects(
      () => createCsr({ domains: [], domainKey: key }),
      /At least one domain/
    )
  )());

test("pemToLeafDerBase64Url extracts the first certificate DER from a PEM chain", () =>
  pipe(
    all({
      leaf: pipe(() => "leaf-cert-bytes", Buffer.from),
      chain: pipe(() => "intermediate-cert-bytes", Buffer.from),
    }),
    ({ leaf, chain }) => ({
      leaf,
      pem: pipe(
        () => [
          "-----BEGIN CERTIFICATE-----",
          leaf.toString("base64"),
          "-----END CERTIFICATE-----",
          "-----BEGIN CERTIFICATE-----",
          chain.toString("base64"),
          "-----END CERTIFICATE-----",
        ],
        callProp("join", "\n")
      )(),
    }),
    tap(({ leaf, pem }) =>
      assert.equal(pemToLeafDerBase64Url(pem), leaf.toString("base64url"))
    )
  )());

test("keyAuthorization rejects invalid or path-traversal challenge tokens", () =>
  pipe(generateAccountKey, (accountKey) =>
    pipe(
      ["../../etc/passwd", "", "bad/token"],
      map((token) =>
        assert.throws(() => keyAuthorization({ token, accountKey }), /token/i)
      )
    )
  )());

test("signJws supports ES384 (P-384) and ES512 (P-521) and rejects unsupported keys", () =>
  pipe(
    [
      ["P-384", "ES384", "sha384"],
      ["P-521", "ES512", "sha512"],
    ],
    map(([namedCurve, expectedAlg, hash]) =>
      pipe(
        { type: "ec", namedCurve },
        generateDomainKey,
        (key) => ({
          key,
          jws: signJws({
            payload: { ok: true },
            url: "https://acme.example/new-account",
            nonce: "nonce-curve",
            accountKey: key,
          }),
        }),
        tap(({ jws }) => assert.equal(decodeJwsHeader(jws).alg, expectedAlg)),
        tap(({ key, jws }) =>
          assert.equal(
            verify(
              hash,
              Buffer.from(`${jws.protected}.${jws.payload}`),
              { key: key.publicKey, dsaEncoding: "ieee-p1363" },
              Buffer.from(jws.signature, "base64url")
            ),
            true
          )
        )
      )
    ),
    pipe(() => "ed25519", generateKeyPairSync),
    (edKey) =>
      assert.throws(
        () =>
          signJws({
            payload: { ok: true },
            url: "https://acme.example/new-account",
            nonce: "nonce-ed",
            accountKey: edKey,
          }),
        /Unsupported/i
      )
  ));

test("generateDomainKey, signJws, and createCsr reject phased-out P-256 and RSA < 3072 keys", () =>
  pipe(
    all({
      p256Key: () => generateKeyPairSync("ec", { namedCurve: "P-256" }),
      rsa2048Key: () => generateKeyPairSync("rsa", { modulusLength: 2048 }),
    }),
    tap(() =>
      assert.throws(
        () => generateDomainKey({ type: "ec", namedCurve: "P-256" }),
        /Unsupported EC curve/
      )
    ),
    tap(() =>
      assert.throws(
        () => generateDomainKey({ type: "rsa", modulusLength: 2048 }),
        /3072/
      )
    ),
    tap(({ p256Key }) =>
      assert.throws(
        () =>
          signJws({
            payload: { ok: true },
            url: "https://acme.example/acct",
            nonce: "nonce-1",
            accountKey: p256Key,
          }),
        /Unsupported key type or curve/
      )
    ),
    tap(({ p256Key }) =>
      assert.rejects(
        () => createCsr({ domains: ["legacy.example"], domainKey: p256Key }),
        /Unsupported key type or curve/
      )
    ),
    tap(({ rsa2048Key }) =>
      assert.throws(
        () =>
          signJws({
            payload: { ok: true },
            url: "https://acme.example/acct",
            nonce: "nonce-1",
            accountKey: rsa2048Key,
          }),
        /3072/
      )
    )
  )());

test("createCsr supports P-384 and P-521 EC keys verified by openssl", () =>
  pipe(
    [
      ["P-384", "ecdsa-with-SHA384"],
      ["P-521", "ecdsa-with-SHA512"],
    ],
    map.series(([namedCurve, expectedSigAlg]) =>
      pipe(
        { type: "ec", namedCurve },
        generateDomainKey,
        pipe(
          (domainKey) => ({ domains: ["ec.example.com"], domainKey }),
          createCsr
        ),
        get("pem"),
        verifyOpensslCsr,
        tap(assertMatch(/DNS:ec\.example\.com/)),
        tap((output) =>
          assert.match(
            output,
            new RegExp(`Signature Algorithm: ${expectedSigAlg}`)
          )
        )
      )
    )
  ));

test("createCsr normalizes IDN via Punycode, omits CN > 64 chars, and rejects invalid domains", () =>
  pipe(
    all({
      key: pipe(() => ({ type: "ec", namedCurve: "P-384" }), generateDomainKey),
      longDomain: () => `sub.${"a".repeat(60)}.example.com`,
    }),
    tap(({ key }) =>
      pipe(
        { domains: ["bücher.example"], domainKey: key },
        createCsr,
        get("pem"),
        verifyOpensslCsr,
        assertMatch(/DNS:xn--bcher-kva\.example/)
      )
    ),
    tap(({ key, longDomain }) =>
      pipe(
        { domains: [longDomain], domainKey: key },
        createCsr,
        get("pem"),
        verifyOpensslCsr,
        tap(assertDoesNotMatch(/Subject: CN/)),
        tap(pipe(callProp("includes", `DNS:${longDomain}`), assert.ok))
      )
    ),
    ({ key }) =>
      pipe(
        ["bad domain", "foo\0bar.com", ""],
        map.series((bad) =>
          assert.rejects(
            () => createCsr({ domains: [bad], domainKey: key }),
            /domain/i
          )
        )
      )
  )());

test("pemToLeafDerBase64Url throws a clear error on malformed PEM", () =>
  pipe(
    ["not a pem", "-----BEGIN CERTIFICATE-----\n"],
    map((input) =>
      assert.throws(() => pemToLeafDerBase64Url(input), /Invalid PEM/)
    )
  ));

test("createCsr consistently returns a Promise", () =>
  pipe(
    generateDomainKey,
    pipe((domainKey) => ({ domains: ["example.com"], domainKey }), createCsr),
    tap(pipe(get("der"), assert.ok)),
    tap(pipe(get("base64url"), assert.ok)),
    tap(pipe(get("pem"), assert.ok))
  )());

test("pemToLeafDerBase64Url rejects corrupt non-base64 content inside PEM markers", () =>
  assert.throws(
    () =>
      pemToLeafDerBase64Url(
        "-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n"
      ),
    /Invalid PEM/
  ));

const datePayload = new Date(0);

test("signJws rejects invalid nonces, empty URLs and non-record payloads", () =>
  pipe(generateAccountKey, (accountKey) =>
    pipe(
      [
        [
          {
            payload: {},
            url: "https://acme.example/acct",
            nonce: "",
            accountKey,
          },
          /nonce/i,
        ],
        [
          {
            payload: {},
            url: "https://acme.example/acct",
            nonce: "bad nonce!",
            accountKey,
          },
          /nonce/i,
        ],
        [{ payload: {}, url: "", nonce: "nonce-1", accountKey }, /url/i],
        [
          {
            payload: datePayload,
            url: "https://acme.example/acct",
            nonce: "nonce-1",
            accountKey,
          },
          /payload/i,
        ],
        [
          {
            payload: undefined,
            url: "https://acme.example/acct",
            nonce: "nonce-1",
            accountKey,
          },
          /payload/i,
        ],
      ],
      map(([args, pattern]) => assert.throws(() => signJws(args), pattern))
    )
  )());

test("signJws rejects prototype property key types and JSON array payloads", () =>
  pipe(
    generateAccountKey,
    tap(() =>
      assert.throws(
        () =>
          signJws({
            payload: { ok: true },
            url: "https://acme.example/acct",
            nonce: "nonce-1",
            accountKey: { asymmetricKeyType: "toString" },
          }),
        /Unsupported key type/i
      )
    ),
    (accountKey) =>
      assert.throws(
        () =>
          signJws({
            payload: ["not", "an", "object"],
            url: "https://acme.example/acct",
            nonce: "nonce-1",
            accountKey,
          }),
        /payload/i
      )
  )());

test("createCsr rejects IPv4 literals, single-label hosts, and single-label wildcards", () =>
  pipe(generateDomainKey, (domainKey) =>
    pipe(
      ["127.0.0.1", "localhost", "*.com"],
      map.series((invalid) =>
        assert.rejects(
          () => createCsr({ domains: [invalid], domainKey }),
          /domain/i
        )
      )
    )
  )());

test("generateDomainKey and publicJwkOf reject unsupported key types and curves", () =>
  pipe(
    tap(() =>
      assert.throws(
        () => generateDomainKey({ type: "ed25519" }),
        /Unsupported key type/
      )
    ),
    tap(() =>
      assert.throws(
        () => generateDomainKey({ type: "ec", namedCurve: "secp256k1" }),
        /Unsupported EC curve/
      )
    ),
    () =>
      assert.throws(
        () => publicJwkOf(generateKeyPairSync("ed25519")),
        /Unsupported JWK key type/
      )
  )());
