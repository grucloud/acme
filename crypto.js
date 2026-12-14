import { createHash, createPublicKey, generateKeyPairSync, sign } from "node:crypto";
import rubico from "rubico";
import callProp from "rubico/x/callProp.js";
import identity from "rubico/x/identity.js";
import size from "rubico/x/size.js";

const { all, assign, eq, get, gt, lt, map, pipe, switchCase } = rubico;

// Encodes bytes or text as unpadded base64url (RFC 7515 / RFC 8555)
export const toBase64Url = (input) => Buffer.from(input).toString("base64url");

const sha256 = (input) => createHash("sha256").update(input).digest();
const sha256Base64Url = pipe([sha256, toBase64Url]);

const privateKeyOf = (key) => get("privateKey", key)(key);

// Generates an ECDSA P-256 key pair suitable for an ACME account
export const generateAccountKey = () => generateKeyPairSync("ec", { namedCurve: "P-256" });

// Generates a domain key pair (EC P-256 by default, or RSA)
export const generateDomainKey = ({ type = "ec", namedCurve = "P-256", modulusLength = 2048 } = {}) =>
  pipe(
    { type, namedCurve, modulusLength },
    [
      switchCase([
        eq(get("type"), "rsa"),
        ({ modulusLength: length }) => generateKeyPairSync("rsa", { modulusLength: length }),
        ({ namedCurve: curve }) => generateKeyPairSync("ec", { namedCurve: curve }),
      ]),
    ],
  );

// Exports canonical public JWK members in RFC 7638 lexicographical order
export const publicJwkOf = pipe([
  privateKeyOf,
  createPublicKey,
  callProp("export", { format: "jwk" }),
  switchCase([
    eq(get("kty"), "EC"),
    ({ crv, kty, x, y }) => ({ crv, kty, x, y }),
    ({ e, kty, n }) => ({ e, kty, n }),
  ]),
]);

// Computes the RFC 7638 SHA-256 JWK thumbprint
export const jwkThumbprint = pipe([publicJwkOf, JSON.stringify, sha256Base64Url]);

// Computes keyAuthorization = token + "." + thumbprint (RFC 8555 §8.1)
export const keyAuthorization = ({ token, accountKey }) => `${token}.${jwkThumbprint(accountKey)}`;

// Computes the TXT record value for dns-01 challenges (RFC 8555 §8.4)
export const dns01Value = pipe([keyAuthorization, sha256Base64Url]);

const jwsAlgOf = switchCase([
  eq(get("asymmetricKeyType"), "rsa"),
  () => "RS256",
  () => "ES256",
]);

const jwsSignBytes = switchCase([
  eq(get("alg"), "ES256"),
  ({ key, data }) => sign("sha256", data, { key, dsaEncoding: "ieee-p1363" }),
  ({ key, data }) => sign("sha256", data, key),
]);

// Signs a flattened JSON Web Signature request body (RFC 8555 §6.2)
export const signJws = ({ payload, url, nonce, accountKey, accountUrl }) =>
  pipe(
    {
      key: privateKeyOf(accountKey),
      payload,
      url,
      nonce,
      accountUrl,
    },
    [
      assign({ alg: pipe([get("key"), jwsAlgOf]) }),
      assign({
        protectedHeader: switchCase([
          get("accountUrl"),
          ({ alg, nonce: n, url: u, accountUrl: kid }) => ({ alg, nonce: n, url: u, kid }),
          ({ alg, nonce: n, url: u, key }) => ({ alg, nonce: n, url: u, jwk: publicJwkOf(key) }),
        ]),
      }),
      assign({
        protectedB64: pipe([get("protectedHeader"), JSON.stringify, toBase64Url]),
        payloadB64: switchCase([
          eq(get("payload"), ""),
          () => "",
          pipe([get("payload"), JSON.stringify, toBase64Url]),
        ]),
      }),
      assign({
        signature: pipe([
          ({ key, alg, protectedB64, payloadB64 }) => ({
            key,
            alg,
            data: Buffer.from(`${protectedB64}.${payloadB64}`),
          }),
          jwsSignBytes,
          toBase64Url,
        ]),
      }),
      ({ protectedB64, payloadB64, signature }) => ({
        protected: protectedB64,
        payload: payloadB64,
        signature,
      }),
    ],
  );

// --- ASN.1 DER primitives & PKCS#10 CSR encoding ---

const encodeLongLength = switchCase([
  eq(get("length"), 0),
  ({ bytes }) => Buffer.from([0x80 | bytes.length, ...bytes]),
  ({ length, bytes }) => encodeLongLength({ length: length >>> 8, bytes: [length & 0xff, ...bytes] }),
]);

const derLength = switchCase([
  lt(identity, 0x80),
  (length) => Buffer.from([length]),
  (length) => encodeLongLength({ length, bytes: [] }),
]);

const derTag = (tag) => (content) => Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
const derSequence = (items) => derTag(0x30)(Buffer.concat(items));
const derSet = (items) => derTag(0x31)(Buffer.concat(items));
const derContext = (num) => (items) => derTag(0xa0 | num)(Buffer.concat(items));
const derOid = (bytes) => derTag(0x06)(Buffer.from(bytes));
const derOctetString = derTag(0x04);
const derBitString = (bytes) => derTag(0x03)(Buffer.concat([Buffer.from([0x00]), bytes]));
const derUtf8String = (text) => derTag(0x0c)(Buffer.from(text, "utf8"));
const derDnsName = (domain) => derTag(0x82)(Buffer.from(domain, "ascii"));

const derZeroInteger = Buffer.from([0x02, 0x01, 0x00]);
const derNull = Buffer.from([0x05, 0x00]);

const OID_CN = [0x55, 0x04, 0x03];
const OID_EXTENSION_REQUEST = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
const OID_SAN = [0x55, 0x1d, 0x11];
const OID_ECDSA_SHA256 = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_RSA_SHA256 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];

const csrAlgIdOf = switchCase([
  eq(get("asymmetricKeyType"), "rsa"),
  () => derSequence([derOid(OID_RSA_SHA256), derNull]),
  () => derSequence([derOid(OID_ECDSA_SHA256)]),
]);

const wrapBase64 = switchCase([
  eq(pipe([get("text"), size]), 0),
  pipe([get("lines"), callProp("join", "\n")]),
  ({ text, lines }) => wrapBase64({ text: text.slice(64), lines: [...lines, text.slice(0, 64)] }),
]);

const derToPem = (label) =>
  pipe([
    (der) => Buffer.from(der).toString("base64"),
    (text) => ({ text, lines: [] }),
    wrapBase64,
    (body) => `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`,
  ]);

const sanExtensionOf = pipe([
  map(derDnsName),
  derSequence,
  derOctetString,
  (value) => derSequence([derOid(OID_SAN), value]),
  (ext) => derSequence([ext]),
  (exts) => derSet([exts]),
  (attrValues) => derSequence([derOid(OID_EXTENSION_REQUEST), attrValues]),
  (attr) => derContext(0)([attr]),
]);

const subjectOf = (cn) => derSequence([derSet([derSequence([derOid(OID_CN), derUtf8String(cn)])])]);

const spkiOf = pipe([createPublicKey, callProp("export", { type: "spki", format: "der" })]);

// Creates a PKCS#10 CSR with Subject CN and SAN dNSName extensions
export const createCsr = ({ domains, domainKey }) =>
  pipe(
    { domains, key: privateKeyOf(domainKey) },
    [
      switchCase([
        gt(pipe([get("domains"), size]), 0),
        identity,
        () => Promise.reject(new Error("At least one domain is required to create a CSR.")),
      ]),
      assign({
        infoDer: ({ domains: list, key }) =>
          derSequence([
            derZeroInteger,
            subjectOf(list[0]),
            spkiOf(key),
            sanExtensionOf(list),
          ]),
      }),
      assign({
        der: ({ infoDer, key }) =>
          derSequence([
            infoDer,
            csrAlgIdOf(key),
            derBitString(sign("sha256", infoDer, key)),
          ]),
      }),
      all({
        der: get("der"),
        base64url: pipe([get("der"), toBase64Url]),
        pem: pipe([get("der"), derToPem("CERTIFICATE REQUEST")]),
      }),
    ],
  );

// Extracts the leaf certificate from a PEM chain and encodes its DER as base64url
export const pemToLeafDerBase64Url = pipe([
  callProp("split", "-----END CERTIFICATE-----"),
  get(0),
  callProp("split", "-----BEGIN CERTIFICATE-----"),
  get(1),
  callProp("split", "\n"),
  map(callProp("trim")),
  callProp("join", ""),
  (base64) => Buffer.from(base64, "base64"),
  toBase64Url,
]);
