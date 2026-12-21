import assert from "node:assert/strict";
import {
  createHash,
  createPublicKey,
  generateKeyPair,
  sign,
} from "node:crypto";
import { domainToASCII } from "node:url";
import { promisify } from "node:util";
import {
  all,
  and,
  append,
  assign,
  callProp,
  eq,
  every,
  first,
  get,
  gte,
  identity,
  isEmpty,
  isIn,
  isObject,
  isString,
  last,
  lt,
  lte,
  map,
  not,
  objOf,
  or,
  pick,
  pipe,
  prepend,
  size,
  switchCase,
  tap,
  uniq,
  when,
} from "riocuru";

const TOKEN_RE = /^[A-Za-z0-9_-]+$/;
const DNS_LABEL_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const ALL_DIGITS_RE = /^\d+$/;
const SUPPORTED_EC_CURVES = ["P-384", "P-521"];
const MIN_RSA_MODULUS_BITS = 3072;

export const isPlainObject = and(isObject, not(Array.isArray));

const assertCond = ({ predicate, message }) =>
  tap(switchCase(predicate, identity, () => assert(false, new Error(message))));

// Encodes bytes or text as unpadded base64url (RFC 7515 / RFC 8555)
export const toBase64Url = (input) => Buffer.from(input).toString("base64url");

const sha256 = (input) => createHash("sha256").update(input).digest();
const sha256Base64Url = pipe(sha256, toBase64Url);

const privateKeyOf = (key) => key?.privateKey ?? key;

// generateKeyPair returning a promise of { publicKey, privateKey }: generating a key, an RSA one above
// all, takes long enough to hold the event loop
const generateKeyPairAsync = promisify(generateKeyPair);

// A promise of an ECDSA P-384 key pair suitable for an ACME account
export const generateAccountKey = () =>
  generateKeyPairAsync("ec", { namedCurve: "P-384" });

// A promise of a domain key pair (EC P-384/P-521, or RSA >= 3072). Invalid options throw at once.
export const generateDomainKey = ({
  type = "ec",
  namedCurve = "P-384",
  modulusLength = MIN_RSA_MODULUS_BITS,
} = {}) =>
  pipe(
    { type, namedCurve, modulusLength },
    switchCase(
      eq(get("type"), "rsa"),
      pipe(
        assertCond({
          predicate: pipe(
            get("modulusLength"),
            and(Number.isInteger, gte(identity, MIN_RSA_MODULUS_BITS))
          ),
          message: `RSA modulusLength must be an integer >= ${MIN_RSA_MODULUS_BITS}.`,
        }),
        ({ modulusLength: length }) =>
          generateKeyPairAsync("rsa", { modulusLength: length })
      ),
      eq(get("type"), "ec"),
      pipe(
        assertCond({
          predicate: pipe(get("namedCurve"), isIn(SUPPORTED_EC_CURVES)),
          message: `Unsupported EC curve; expected one of ${SUPPORTED_EC_CURVES.join(
            ", "
          )}.`,
        }),
        ({ namedCurve: curve }) =>
          generateKeyPairAsync("ec", { namedCurve: curve })
      ),
      ({ type: unsupported }) =>
        assert(false, new Error(`Unsupported key type: ${unsupported}`))
    )
  );

// Exports canonical public JWK members in RFC 7638 lexicographical order
export const publicJwkOf = pipe(
  privateKeyOf,
  createPublicKey,
  callProp("export", { format: "jwk" }),
  switchCase(
    eq(get("kty"), "EC"),
    pick(["crv", "kty", "x", "y"]),
    eq(get("kty"), "RSA"),
    pick(["e", "kty", "n"]),
    ({ kty }) => assert(false, new Error(`Unsupported JWK key type: ${kty}`))
  )
);

// Computes the RFC 7638 SHA-256 JWK thumbprint
export const jwkThumbprint = pipe(publicJwkOf, JSON.stringify, sha256Base64Url);

export const isBase64UrlToken = and(isString, (token) => TOKEN_RE.test(token));

// Validates RFC 8555 challenge token base64url characters to prevent path traversal
export const validateToken = assertCond({
  predicate: isBase64UrlToken,
  message: "Invalid ACME challenge token.",
});

// Validates RFC 8555 Replay-Nonce base64url characters
export const validateNonce = assertCond({
  predicate: isBase64UrlToken,
  message: "Invalid ACME Replay-Nonce.",
});

// Computes keyAuthorization = token + "." + thumbprint (RFC 8555 §8.1)
export const keyAuthorization = ({ token, accountKey }) =>
  pipe(token, validateToken, append(`.${jwkThumbprint(accountKey)}`));

// Computes the TXT record value for dns-01 challenges (RFC 8555 §8.4)
export const dns01Value = pipe(keyAuthorization, sha256Base64Url);

// --- ASN.1 DER primitives & PKCS#10 CSR encoding ---

const encodeLongLength = (state) =>
  pipe(
    state,
    switchCase(
      eq(get("remaining"), 0),
      pipe(({ bytes }) => [0x80 | bytes.length, ...bytes], Buffer.from),
      pipe(
        ({ remaining, bytes }) => ({
          remaining: remaining >>> 8,
          bytes: [remaining & 0xff, ...bytes],
        }),
        encodeLongLength
      )
    )
  );

const derLength = switchCase(
  lt(identity, 0x80),
  pipe((length) => [length], Buffer.from),
  pipe((length) => ({ remaining: length, bytes: [] }), encodeLongLength)
);

const wrap = (item) => [item];

const derTag = (tag) => (content) =>
  Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
const derSequence = pipe(Buffer.concat, derTag(0x30));
const derSet = pipe(Buffer.concat, derTag(0x31));
const derContext = (num) => pipe(Buffer.concat, derTag(0xa0 | num));
const derOid = pipe(Buffer.from, derTag(0x06));
const derOctetString = derTag(0x04);
const derBitString = pipe(
  (bytes) => [Buffer.from([0x00]), bytes],
  Buffer.concat,
  derTag(0x03)
);
const derUtf8String = pipe((text) => Buffer.from(text, "utf8"), derTag(0x0c));
const derDnsName = pipe((domain) => Buffer.from(domain, "ascii"), derTag(0x82));

const derZeroInteger = Buffer.from([0x02, 0x01, 0x00]);
const derNull = Buffer.from([0x05, 0x00]);

const OID_CN = [0x55, 0x04, 0x03];
const OID_EXTENSION_REQUEST = [
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e,
];
const OID_SAN = [0x55, 0x1d, 0x11];
const OID_ECDSA_SHA384 = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_ECDSA_SHA512 = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
const OID_RSA_SHA256 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];

const KEY_SPECS = new Map([
  [
    "rsa",
    {
      jwsAlg: "RS256",
      hash: "sha256",
      csrOid: OID_RSA_SHA256,
      withNull: true,
      isEc: false,
    },
  ],
  [
    "secp384r1",
    {
      jwsAlg: "ES384",
      hash: "sha384",
      csrOid: OID_ECDSA_SHA384,
      withNull: false,
      isEc: true,
    },
  ],
  [
    "secp521r1",
    {
      jwsAlg: "ES512",
      hash: "sha512",
      csrOid: OID_ECDSA_SHA512,
      withNull: false,
      isEc: true,
    },
  ],
  [
    "P-384",
    {
      jwsAlg: "ES384",
      hash: "sha384",
      csrOid: OID_ECDSA_SHA384,
      withNull: false,
      isEc: true,
    },
  ],
  [
    "P-521",
    {
      jwsAlg: "ES512",
      hash: "sha512",
      csrOid: OID_ECDSA_SHA512,
      withNull: false,
      isEc: true,
    },
  ],
]);

const keySpecName = switchCase(
  eq(get("asymmetricKeyType"), "rsa"),
  pipe(
    assertCond({
      predicate: pipe(
        get("asymmetricKeyDetails.modulusLength"),
        gte(identity, MIN_RSA_MODULUS_BITS)
      ),
      message: `RSA key modulusLength must be >= ${MIN_RSA_MODULUS_BITS}.`,
    }),
    () => "rsa"
  ),
  eq(get("asymmetricKeyType"), "ec"),
  get("asymmetricKeyDetails.namedCurve"),
  get("asymmetricKeyType")
);

const keySpecOf = pipe(
  keySpecName,
  switchCase(
    (name) => KEY_SPECS.has(name),
    (name) => KEY_SPECS.get(name),
    (name) => assert(false, new Error(`Unsupported key type or curve: ${name}`))
  )
);

const jwsSignKey = switchCase(
  get("spec.isEc"),
  all({ key: get("key"), dsaEncoding: "ieee-p1363" }),
  get("key")
);

const jwsSignBytes = (ctx) =>
  pipe(ctx, jwsSignKey, (signKey) => sign(ctx.spec.hash, ctx.data, signKey));

const validateJwsUrl = assertCond({
  predicate: and(isString, not(isEmpty)),
  message: "Invalid JWS url.",
});
const validateJwsPayload = assertCond({
  predicate: or(eq(identity, ""), isPlainObject),
  message: "Invalid JWS payload; expected plain object or empty string.",
});

// Signs a flattened JSON Web Signature request body (RFC 8555 §6.2)
export const signJws = ({ payload, url, nonce, accountKey, accountUrl }) =>
  pipe(
    accountKey,
    tap(() => validateNonce(nonce)),
    tap(() => validateJwsUrl(url)),
    tap(() => validateJwsPayload(payload)),
    privateKeyOf,
    objOf("key"),
    assign({ spec: pipe(get("key"), keySpecOf) }),
    assign({ alg: get("spec.jwsAlg") }),
    assign({
      protectedHeader: switchCase(
        () => Boolean(accountUrl),
        ({ alg }) => ({ alg, nonce, url, kid: accountUrl }),
        all({
          alg: get("alg"),
          nonce,
          url,
          jwk: pipe(get("key"), publicJwkOf),
        })
      ),
    }),
    assign({
      protectedB64: pipe(get("protectedHeader"), JSON.stringify, toBase64Url),
      payloadB64: () =>
        pipe(
          payload,
          switchCase(
            eq(identity, ""),
            "",
            pipe(JSON.stringify, toBase64Url)
          )
        ),
    }),
    assign({
      signature: pipe(
        ({ key, spec, protectedB64, payloadB64 }) => ({
          key,
          spec,
          data: Buffer.from(`${protectedB64}.${payloadB64}`),
        }),
        jwsSignBytes,
        toBase64Url
      ),
    }),
    all({
      protected: get("protectedB64"),
      payload: get("payloadB64"),
      signature: get("signature"),
    })
  );

const csrAlgIdOf = (spec) =>
  pipe(
    spec,
    get("csrOid"),
    derOid,
    switchCase(
      () => spec.withNull,
      (oid) => [oid, derNull],
      (oid) => [oid]
    ),
    derSequence
  );

const wrapBase64 = (state) =>
  pipe(
    state,
    switchCase(
      eq(pipe(get("text"), size), 0),
      pipe(get("lines"), callProp("join", "\n")),
      pipe(
        ({ text, lines }) => ({
          text: text.slice(64),
          lines: [...lines, text.slice(0, 64)],
        }),
        wrapBase64
      )
    )
  );

const derToPem = (label) =>
  pipe(
    (der) => Buffer.from(der).toString("base64"),
    (text) => ({ text, lines: [] }),
    wrapBase64,
    (body) => `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`
  );

const sanExtensionOf = pipe(
  map(derDnsName),
  derSequence,
  derOctetString,
  (value) => [derOid(OID_SAN), value],
  derSequence,
  wrap,
  derSequence,
  wrap,
  derSet,
  (attrValues) => [derOid(OID_EXTENSION_REQUEST), attrValues],
  derSequence,
  wrap,
  derContext(0)
);

const subjectOf = pipe(
  derUtf8String,
  (value) => [derOid(OID_CN), value],
  derSequence,
  wrap,
  derSet,
  wrap,
  derSequence
);

const subjectForDomain = switchCase(
  lte(size, 64),
  subjectOf,
  pipe(() => [], derSequence)
);

const spkiOf = pipe(
  createPublicKey,
  callProp("export", { type: "spki", format: "der" })
);

const stripWildcard = when(callProp("startsWith", "*."), callProp("slice", 2));

const toAsciiDomain = switchCase(
  callProp("startsWith", "*."),
  pipe(
    callProp("slice", 2),
    assertCond({
      predicate: and(not(isEmpty), not(callProp("includes", "*"))),
      message: "Invalid wildcard domain.",
    }),
    domainToASCII,
    assertCond({ predicate: not(isEmpty), message: "Invalid domain name." }),
    callProp("toLowerCase"),
    prepend("*.")
  ),
  pipe(
    domainToASCII,
    assertCond({ predicate: not(isEmpty), message: "Invalid domain name." }),
    callProp("toLowerCase")
  )
);

const isValidAsciiDomain = and(
  not(isEmpty),
  lte(size, 253),
  pipe(
    stripWildcard,
    callProp("split", "."),
    and(
      gte(size, 2),
      every((label) => DNS_LABEL_RE.test(label)),
      pipe(
        last,
        not((tld) => ALL_DIGITS_RE.test(tld))
      )
    )
  )
);

export const normalizeDomain = pipe(
  assertCond({
    predicate: and(
      isString,
      not(isEmpty),
      not((d) => /\s|\0/.test(d))
    ),
    message: "Invalid domain name.",
  }),
  callProp("toLowerCase"),
  toAsciiDomain,
  assertCond({ predicate: isValidAsciiDomain, message: "Invalid domain name." })
);

export const normalizeDomains = pipe(
  assertCond({
    predicate: and(Array.isArray, not(isEmpty)),
    message: "At least one domain is required to create an order or CSR.",
  }),
  map(normalizeDomain),
  uniq
);

// Creates a PKCS#10 CSR with Subject CN (when <= 64 chars) and SAN dNSName extensions
export const createCsr = ({ domains, domainKey }) =>
  pipe(
    Promise.resolve(domains),
    normalizeDomains,
    (normalizedDomains) => ({
      normalizedDomains,
      key: privateKeyOf(domainKey),
    }),
    assign({ spec: pipe(get("key"), keySpecOf) }),
    assign({
      infoDer: pipe(
        ({ normalizedDomains, key }) => [
          derZeroInteger,
          subjectForDomain(normalizedDomains[0]),
          spkiOf(key),
          sanExtensionOf(normalizedDomains),
        ],
        derSequence
      ),
    }),
    assign({
      der: ({ infoDer, key, spec }) =>
        pipe(
          () => sign(spec.hash, infoDer, key),
          derBitString,
          (sig) => [infoDer, csrAlgIdOf(spec), sig],
          derSequence
        )(),
    }),
    all({
      der: get("der"),
      base64url: pipe(get("der"), toBase64Url),
      pem: pipe(get("der"), derToPem("CERTIFICATE REQUEST")),
    })
  );

const isCanonicalBase64 = (base64) =>
  pipe(
    base64,
    (b) => Buffer.from(b, "base64"),
    callProp("toString", "base64"),
    eq(identity, base64)
  );

// Extracts the leaf certificate from a PEM chain and encodes its DER as base64url
export const pemToLeafDerBase64Url = pipe(
  assertCond({
    predicate: and(
      isString,
      callProp("includes", "-----BEGIN CERTIFICATE-----"),
      callProp("includes", "-----END CERTIFICATE-----")
    ),
    message: "Invalid PEM certificate.",
  }),
  callProp("split", "-----BEGIN CERTIFICATE-----"),
  get(1),
  assertCond({
    predicate: and(isString, callProp("includes", "-----END CERTIFICATE-----")),
    message: "Invalid PEM certificate.",
  }),
  callProp("split", "-----END CERTIFICATE-----"),
  first,
  callProp("split", "\n"),
  map(callProp("trim")),
  callProp("join", ""),
  assertCond({
    predicate: and(not(isEmpty), isCanonicalBase64),
    message: "Invalid PEM certificate.",
  }),
  (base64) => Buffer.from(base64, "base64"),
  assertCond({ predicate: not(isEmpty), message: "Invalid PEM certificate." }),
  toBase64Url
);

// Internal DER/PEM helpers shared with the local ACME test server
export const der = {
  derTag,
  derSequence,
  derSet,
  derContext,
  derOid,
  derOctetString,
  derBitString,
  derUtf8String,
  derDnsName,
  derToPem,
  OID_CN,
  OID_SAN,
  OID_ECDSA_SHA384,
};
