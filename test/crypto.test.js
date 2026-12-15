import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, createPublicKey, generateKeyPairSync, verify } from "node:crypto";
import { test } from "node:test";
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

test("publicJwkOf exports canonical RFC 7638 keys for EC and RSA", () => {
  const ec = generateAccountKey();
  const ecJwk = publicJwkOf(ec);
  assert.deepEqual(Object.keys(ecJwk), ["crv", "kty", "x", "y"]);
  assert.equal(ecJwk.kty, "EC");
  assert.equal(ecJwk.crv, "P-384");

  const rsa = generateDomainKey({ type: "rsa", modulusLength: 3072 });
  const rsaJwk = publicJwkOf(rsa);
  assert.deepEqual(Object.keys(rsaJwk), ["e", "kty", "n"]);
  assert.equal(rsaJwk.kty, "RSA");
});

test("jwkThumbprint, keyAuthorization, and dns01Value compute RFC 8555 values", () => {
  const accountKey = generateAccountKey();
  const thumbprint = jwkThumbprint(accountKey);
  assert.equal(thumbprint, createHash("sha256").update(JSON.stringify(publicJwkOf(accountKey))).digest("base64url"));

  const authz = keyAuthorization({ token: "abc-123", accountKey });
  assert.equal(authz, `abc-123.${thumbprint}`);

  const dns = dns01Value({ token: "abc-123", accountKey });
  assert.equal(dns, createHash("sha256").update(authz).digest("base64url"));
});

test("signJws produces valid ES384, RS256, and POST-as-GET signatures", () => {
  const ecKey = generateAccountKey();
  const jwsWithJwk = signJws({
    payload: { termsOfServiceAgreed: true },
    url: "https://acme.example/new-account",
    nonce: "nonce-1",
    accountKey: ecKey,
  });

  const header1 = JSON.parse(Buffer.from(jwsWithJwk.protected, "base64url").toString("utf8"));
  assert.equal(header1.alg, "ES384");
  assert.equal(header1.nonce, "nonce-1");
  assert.equal(header1.url, "https://acme.example/new-account");
  assert.deepEqual(header1.jwk, publicJwkOf(ecKey));
  assert.equal(header1.kid, undefined);
  assert.equal(
    verify(
      "sha384",
      Buffer.from(`${jwsWithJwk.protected}.${jwsWithJwk.payload}`),
      { key: ecKey.publicKey, dsaEncoding: "ieee-p1363" },
      Buffer.from(jwsWithJwk.signature, "base64url"),
    ),
    true,
  );

  // POST-as-GET with kid
  const postAsGet = signJws({
    payload: "",
    url: "https://acme.example/order/1",
    nonce: "nonce-2",
    accountKey: ecKey,
    accountUrl: "https://acme.example/acct/1",
  });
  const header2 = JSON.parse(Buffer.from(postAsGet.protected, "base64url").toString("utf8"));
  assert.equal(postAsGet.payload, "");
  assert.equal(header2.kid, "https://acme.example/acct/1");
  assert.equal(header2.jwk, undefined);
  assert.equal(
    verify(
      "sha384",
      Buffer.from(`${postAsGet.protected}.${postAsGet.payload}`),
      { key: ecKey.publicKey, dsaEncoding: "ieee-p1363" },
      Buffer.from(postAsGet.signature, "base64url"),
    ),
    true,
  );

  // RS256 (RSA >= 3072)
  const rsaKey = generateDomainKey({ type: "rsa", modulusLength: 3072 });
  const rsaJws = signJws({
    payload: { ok: true },
    url: "https://acme.example/new-order",
    nonce: "nonce-3",
    accountKey: rsaKey,
  });
  const rsaHeader = JSON.parse(Buffer.from(rsaJws.protected, "base64url").toString("utf8"));
  assert.equal(rsaHeader.alg, "RS256");
  assert.equal(
    verify(
      "sha256",
      Buffer.from(`${rsaJws.protected}.${rsaJws.payload}`),
      rsaKey.publicKey,
      Buffer.from(rsaJws.signature, "base64url"),
    ),
    true,
  );
});

test("createCsr encodes valid PKCS#10 EC and RSA CSRs verified by openssl", async () => {
  for (const key of [
    generateDomainKey({ type: "ec", namedCurve: "P-384" }),
    generateDomainKey({ type: "rsa", modulusLength: 3072 }),
  ]) {
    const domains = ["example.com", "www.example.com", "api.example.com"];
    const csr = await createCsr({ domains, domainKey: key });
    assert.ok(csr.pem.startsWith("-----BEGIN CERTIFICATE REQUEST-----\n"));
    assert.ok(csr.pem.endsWith("-----END CERTIFICATE REQUEST-----\n"));
    assert.equal(csr.base64url, toBase64Url(csr.der));

    const output = execFileSync("openssl", ["req", "-noout", "-verify", "-text"], {
      input: csr.pem,
      encoding: "utf8",
    });
    assert.match(output, /Subject: CN\s*=\s*example\.com/);
    assert.match(output, /DNS:example\.com, DNS:www\.example\.com, DNS:api\.example\.com/);
    assert.equal(createPublicKey(key.privateKey).asymmetricKeyType, key.publicKey.asymmetricKeyType);
  }
});

test("createCsr rejects when no domains are supplied", async () => {
  const key = generateDomainKey();
  await assert.rejects(() => createCsr({ domains: [], domainKey: key }), /At least one domain/);
});

test("pemToLeafDerBase64Url extracts the first certificate DER from a PEM chain", () => {
  const leaf = Buffer.from("leaf-cert-bytes");
  const chain = Buffer.from("intermediate-cert-bytes");
  const pem = [
    "-----BEGIN CERTIFICATE-----",
    leaf.toString("base64"),
    "-----END CERTIFICATE-----",
    "-----BEGIN CERTIFICATE-----",
    chain.toString("base64"),
    "-----END CERTIFICATE-----",
  ].join("\n");

  assert.equal(pemToLeafDerBase64Url(pem), leaf.toString("base64url"));
});

test("keyAuthorization rejects invalid or path-traversal challenge tokens", () => {
  const accountKey = generateAccountKey();
  assert.throws(() => keyAuthorization({ token: "../../etc/passwd", accountKey }), /token/i);
  assert.throws(() => keyAuthorization({ token: "", accountKey }), /token/i);
  assert.throws(() => keyAuthorization({ token: "bad/token", accountKey }), /token/i);
});

test("signJws supports ES384 (P-384) and ES512 (P-521) and rejects unsupported keys", () => {
  for (const [namedCurve, expectedAlg, hash] of [
    ["P-384", "ES384", "sha384"],
    ["P-521", "ES512", "sha512"],
  ]) {
    const key = generateDomainKey({ type: "ec", namedCurve });
    const jws = signJws({
      payload: { ok: true },
      url: "https://acme.example/new-account",
      nonce: "nonce-curve",
      accountKey: key,
    });
    const header = JSON.parse(Buffer.from(jws.protected, "base64url").toString("utf8"));
    assert.equal(header.alg, expectedAlg);
    assert.equal(
      verify(
        hash,
        Buffer.from(`${jws.protected}.${jws.payload}`),
        { key: key.publicKey, dsaEncoding: "ieee-p1363" },
        Buffer.from(jws.signature, "base64url"),
      ),
      true,
    );
  }

  const edKey = generateKeyPairSync("ed25519");
  assert.throws(
    () =>
      signJws({
        payload: { ok: true },
        url: "https://acme.example/new-account",
        nonce: "nonce-ed",
        accountKey: edKey,
      }),
    /Unsupported/i,
  );
});

test("generateDomainKey, signJws, and createCsr reject phased-out P-256 and RSA < 3072 keys", async () => {
  assert.throws(() => generateDomainKey({ type: "ec", namedCurve: "P-256" }), /Unsupported EC curve/);
  assert.throws(() => generateDomainKey({ type: "rsa", modulusLength: 2048 }), /3072/);

  const p256Key = generateKeyPairSync("ec", { namedCurve: "P-256" });
  assert.throws(
    () => signJws({ payload: { ok: true }, url: "https://acme.example/acct", nonce: "nonce-1", accountKey: p256Key }),
    /Unsupported key type or curve/,
  );
  await assert.rejects(
    () => createCsr({ domains: ["legacy.example"], domainKey: p256Key }),
    /Unsupported key type or curve/,
  );

  const rsa2048Key = generateKeyPairSync("rsa", { modulusLength: 2048 });
  assert.throws(
    () => signJws({ payload: { ok: true }, url: "https://acme.example/acct", nonce: "nonce-1", accountKey: rsa2048Key }),
    /3072/,
  );
});

test("createCsr supports P-384 and P-521 EC keys verified by openssl", async () => {
  for (const [namedCurve, expectedSigAlg] of [
    ["P-384", "ecdsa-with-SHA384"],
    ["P-521", "ecdsa-with-SHA512"],
  ]) {
    const key = generateDomainKey({ type: "ec", namedCurve });
    const csr = await createCsr({ domains: ["ec.example.com"], domainKey: key });
    const output = execFileSync("openssl", ["req", "-noout", "-verify", "-text"], {
      input: csr.pem,
      encoding: "utf8",
    });
    assert.match(output, /DNS:ec\.example\.com/);
    assert.match(output, new RegExp(`Signature Algorithm: ${expectedSigAlg}`));
  }
});

test("createCsr normalizes IDN via Punycode, omits CN > 64 chars, and rejects invalid domains", async () => {
  const key = generateDomainKey({ type: "ec", namedCurve: "P-384" });

  const idnCsr = await createCsr({ domains: ["bücher.example"], domainKey: key });
  const idnOutput = execFileSync("openssl", ["req", "-noout", "-verify", "-text"], {
    input: idnCsr.pem,
    encoding: "utf8",
  });
  assert.match(idnOutput, /DNS:xn--bcher-kva\.example/);

  const longDomain = `sub.${"a".repeat(60)}.example.com`;
  const longCsr = await createCsr({ domains: [longDomain], domainKey: key });
  const longOutput = execFileSync("openssl", ["req", "-noout", "-verify", "-text"], {
    input: longCsr.pem,
    encoding: "utf8",
  });
  assert.doesNotMatch(longOutput, /Subject: CN/);
  assert.match(longOutput, new RegExp(`DNS:${longDomain.replaceAll(".", "\\.")}`));

  for (const bad of ["bad domain", "foo\0bar.com", ""]) {
    await assert.rejects(() => createCsr({ domains: [bad], domainKey: key }), /domain/i);
  }
});

test("pemToLeafDerBase64Url throws a clear error on malformed PEM", () => {
  assert.throws(() => pemToLeafDerBase64Url("not a pem"), /Invalid PEM/);
  assert.throws(() => pemToLeafDerBase64Url("-----BEGIN CERTIFICATE-----\n"), /Invalid PEM/);
});

test("createCsr consistently returns a Promise", async () => {
  const key = generateDomainKey();
  const pending = createCsr({ domains: ["example.com"], domainKey: key });
  assert.equal(pending instanceof Promise, true);
  const csr = await pending;
  assert.ok(csr.der);
  assert.ok(csr.base64url);
  assert.ok(csr.pem);
});

test("pemToLeafDerBase64Url rejects corrupt non-base64 content inside PEM markers", () => {
  const corruptPem = "-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n";
  assert.throws(() => pemToLeafDerBase64Url(corruptPem), /Invalid PEM/);
});

test("signJws rejects empty or malformed nonce, empty url, and undefined payload", () => {
  const accountKey = generateAccountKey();
  assert.throws(
    () => signJws({ payload: {}, url: "https://acme.example/acct", nonce: "", accountKey }),
    /nonce/i,
  );
  assert.throws(
    () => signJws({ payload: {}, url: "https://acme.example/acct", nonce: "bad nonce!", accountKey }),
    /nonce/i,
  );
  assert.throws(
    () => signJws({ payload: {}, url: "", nonce: "nonce-1", accountKey }),
    /url/i,
  );
  assert.throws(
    () => signJws({ payload: undefined, url: "https://acme.example/acct", nonce: "nonce-1", accountKey }),
    /payload/i,
  );
});

test("signJws rejects prototype property key types and JSON array payloads", () => {
  const accountKey = generateAccountKey();
  assert.throws(
    () =>
      signJws({
        payload: { ok: true },
        url: "https://acme.example/acct",
        nonce: "nonce-1",
        accountKey: { asymmetricKeyType: "toString" },
      }),
    /Unsupported key type/i,
  );
  assert.throws(
    () =>
      signJws({
        payload: ["not", "an", "object"],
        url: "https://acme.example/acct",
        nonce: "nonce-1",
        accountKey,
      }),
    /payload/i,
  );
});

test("createCsr rejects IPv4 literals, single-label hosts, and single-label wildcards", async () => {
  const key = generateDomainKey();
  for (const invalid of ["127.0.0.1", "localhost", "*.com"]) {
    await assert.rejects(() => createCsr({ domains: [invalid], domainKey: key }), /domain/i);
  }
});

test("generateDomainKey and publicJwkOf reject unsupported key types and curves", () => {
  assert.throws(() => generateDomainKey({ type: "ed25519" }), /Unsupported key type/);
  assert.throws(() => generateDomainKey({ type: "ec", namedCurve: "secp256k1" }), /Unsupported EC curve/);
  assert.throws(() => publicJwkOf(generateKeyPairSync("ed25519")), /Unsupported JWK key type/);
});
