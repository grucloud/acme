import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, createPublicKey, verify } from "node:crypto";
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
  assert.equal(ecJwk.crv, "P-256");

  const rsa = generateDomainKey({ type: "rsa", modulusLength: 2048 });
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

test("signJws produces valid ES256, RS256, and POST-as-GET signatures", () => {
  const ecKey = generateAccountKey();
  const jwsWithJwk = signJws({
    payload: { termsOfServiceAgreed: true },
    url: "https://acme.example/new-account",
    nonce: "nonce-1",
    accountKey: ecKey,
  });

  const header1 = JSON.parse(Buffer.from(jwsWithJwk.protected, "base64url").toString("utf8"));
  assert.equal(header1.alg, "ES256");
  assert.equal(header1.nonce, "nonce-1");
  assert.equal(header1.url, "https://acme.example/new-account");
  assert.deepEqual(header1.jwk, publicJwkOf(ecKey));
  assert.equal(header1.kid, undefined);
  assert.equal(
    verify(
      "sha256",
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
      "sha256",
      Buffer.from(`${postAsGet.protected}.${postAsGet.payload}`),
      { key: ecKey.publicKey, dsaEncoding: "ieee-p1363" },
      Buffer.from(postAsGet.signature, "base64url"),
    ),
    true,
  );

  // RS256
  const rsaKey = generateDomainKey({ type: "rsa", modulusLength: 2048 });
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

test("createCsr encodes valid PKCS#10 EC and RSA CSRs verified by openssl", () => {
  for (const key of [
    generateDomainKey({ type: "ec", namedCurve: "P-256" }),
    generateDomainKey({ type: "rsa", modulusLength: 2048 }),
  ]) {
    const domains = ["example.com", "www.example.com", "api.example.com"];
    const csr = createCsr({ domains, domainKey: key });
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
