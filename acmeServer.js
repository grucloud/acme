import {
  createHash,
  createPublicKey,
  randomBytes,
  sign,
  verify,
} from "node:crypto";
import { once } from "node:events";
import { createServer as createHttpServer } from "node:http";
import { text } from "node:stream/consumers";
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
  isString,
  lte,
  map,
  not,
  or,
  pick,
  pipe,
  pluck,
  prepend,
  set,
  some,
  switchCase,
  tap,
  tryCatch,
  unless,
  when,
} from "riocuru";
import {
  der,
  generateAccountKey,
  isPlainObject,
  pemToLeafDerBase64Url,
} from "./crypto.js";

const ACME_ERR = "urn:ietf:params:acme:error:";
const DEFAULT_HOST = "127.0.0.1";
const MAX_CN_BYTES = 64;
const FINALIZE_SUFFIX = "/finalize";
const PRIVATE_JWK_FIELDS = ["d", "p", "q", "dp", "dq", "qi"];

const OID_BASIC_CONSTRAINTS = [0x55, 0x1d, 0x13];
const OID_KEY_USAGE = [0x55, 0x1d, 0x0f];
const OID_EXT_KEY_USAGE = [0x55, 0x1d, 0x25];
const OID_SERVER_AUTH = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

const VERIFY_SPECS = new Map([
  [
    "ES384",
    {
      hash: "sha384",
      verifyKey: (key) => ({ key, dsaEncoding: "ieee-p1363" }),
      matchesKey: and(
        eq(get("asymmetricKeyType"), "ec"),
        eq(get("asymmetricKeyDetails.namedCurve"), "secp384r1")
      ),
    },
  ],
  [
    "ES512",
    {
      hash: "sha512",
      verifyKey: (key) => ({ key, dsaEncoding: "ieee-p1363" }),
      matchesKey: and(
        eq(get("asymmetricKeyType"), "ec"),
        eq(get("asymmetricKeyDetails.namedCurve"), "secp521r1")
      ),
    },
  ],
  [
    "RS256",
    {
      hash: "sha256",
      verifyKey: identity,
      matchesKey: eq(get("asymmetricKeyType"), "rsa"),
    },
  ],
]);
const SUPPORTED_ALGS = [...VERIFY_SPECS.keys()];
const formatHost = switchCase(
  callProp("includes", ":"),
  pipe(prepend("["), append("]")),
  identity
);
const hasPrivateJwkField = (jwk) =>
  pipe(
    PRIVATE_JWK_FIELDS,
    some((k) => Object.hasOwn(jwk, k))
  );

const { derUtf8String } = der;
const DER_VERSION_V3 = der.derContext(0)([Buffer.from([0x02, 0x01, 0x02])]);
const DER_ECDSA_SHA384_ALG = der.derSequence([
  der.derOid(der.OID_ECDSA_SHA384),
]);
const DER_BOOL_TRUE = Buffer.from([0x01, 0x01, 0xff]);
const CA_COMMON_NAME = "Acme Test CA";

const mapGet = (map) => (key) => map.get(key);

const reject = (error) => Promise.reject(error);

const acmeError = ({ status, code, detail }) =>
  Object.assign(new Error(detail), {
    status,
    type: `${ACME_ERR}${code}`,
    detail,
  });

const failAcme = (status, code, detail) => () =>
  reject(acmeError({ status, code, detail }));

// --- Pure-Node ASN.1 TLV reader & X.509 v3 certificate builder ---

const readTlvLength = ({ buf, offset }) =>
  pipe(
    buf,
    callProp("at", offset + 1),
    switchCase(
      eq((lenByte) => lenByte & 0x80, 0),
      all({ length: identity, headerLen: 2 }),
      pipe(
        (lenByte) => lenByte & 0x7f,
        switchCase(
          and(
            lte(1),
            gte(4),
            lte((numBytes) => offset + 2 + numBytes, buf.length)
          ),
          (numBytes) => ({
            length: buf.readUIntBE(offset + 2, numBytes),
            headerLen: 2 + numBytes,
          }),
          failAcme(400, "badCSR", "Malformed DER length in CSR.")
        )
      )
    )
  );

const readTlv = (offset) => (buf) =>
  pipe(
    { buf, offset },
    unless(
      lte(({ offset: o }) => o + 2, buf.length),
      failAcme(400, "badCSR", "Truncated DER element in CSR.")
    ),
    assign({ meta: readTlvLength }),
    assign({
      start: ({ offset: o, meta }) => o + meta.headerLen,
      end: ({ offset: o, meta }) => o + meta.headerLen + meta.length,
    }),
    unless(
      lte(get("end"), buf.length),
      failAcme(400, "badCSR", "DER element exceeds CSR buffer length.")
    ),
    ({ buf: b, offset: o, start, end }) => ({
      tag: b[o],
      raw: b.subarray(o, end),
      content: b.subarray(start, end),
      next: end,
    })
  );

const assertTag = (expectedTag) =>
  switchCase(
    eq(get("tag"), expectedTag),
    identity,
    failAcme(400, "badCSR", "Unexpected ASN.1 tag in CSR.")
  );

const jwkToPublicKey = (key) => createPublicKey({ key, format: "jwk" });
const spkiToPublicKey = (key) =>
  createPublicKey({ key, format: "der", type: "spki" });

const canonicalJwkOf = pipe(
  callProp("export", { format: "jwk" }),
  switchCase(
    eq(get("kty"), "EC"),
    pick(["crv", "kty", "x", "y"]),
    pick(["e", "kty", "n"])
  )
);

const thumbprintOf = pipe(canonicalJwkOf, JSON.stringify, (json) =>
  createHash("sha256").update(json).digest("base64url")
);

const extractSpkiFromCsr = pipe(
  unless(isString, failAcme(400, "badCSR", "Missing CSR string.")),
  (csrB64) => Buffer.from(csrB64, "base64url"),
  readTlv(0),
  assertTag(0x30),
  pipe(get("content"), readTlv(0)),
  assertTag(0x30),
  get("content"),
  all({ info: identity, version: readTlv(0) }),
  assign({ subject: ({ info, version }) => pipe(info, readTlv(version.next)) }),
  assign({ spki: ({ info, subject }) => pipe(info, readTlv(subject.next)) }),
  get("spki"),
  assertTag(0x30),
  get("raw"),
  tryCatch(
    tap(spkiToPublicKey),
    failAcme(400, "badCSR", "Invalid SubjectPublicKeyInfo in CSR.")
  )
);

const pad2 = pipe(String, callProp("padStart", 2, "0"));

const formatUtcTime = pipe(
  callProp("toZonedDateTimeISO", "UTC"),
  ({ year, month, day, hour, minute, second }) => [
    year % 100,
    month,
    day,
    hour,
    minute,
    second,
  ],
  map(pad2),
  callProp("join", ""),
  (stamp) => Buffer.from(`${stamp}Z`, "ascii"),
  der.derTag(0x17)
);

const validityDer = pipe(
  (d) => ({ now: Temporal.Now.instant(), days: d }),
  all({
    notBefore: get("now"),
    notAfter: ({ now, days: d }) => now.add({ hours: d * 24 }),
  }),
  ({ notBefore, notAfter }) => [
    formatUtcTime(notBefore),
    formatUtcTime(notAfter),
  ],
  der.derSequence
);

const randomSerialDer = () =>
  pipe(
    16,
    randomBytes,
    tap(
      pipe(
        all({
          buf: identity,
          byte: (buf) => (buf[0] & 0x7f) | 0x01,
        }),
        ({ buf, byte }) => buf.writeUInt8(byte, 0)
      )
    ),
    der.derTag(0x02)
  );

const nameForCn = pipe(
  derUtf8String,
  (val) => [der.derOid(der.OID_CN), val],
  der.derSequence,
  (seq) => [seq],
  der.derSet,
  (set) => [set],
  der.derSequence
);

const derExtension = ({ oid, critical = false, value }) =>
  pipe(
    oid,
    der.derOid,
    (encodedOid) => [encodedOid],
    when(
      () => critical,
      (items) => [...items, DER_BOOL_TRUE]
    ),
    (items) => [...items, der.derOctetString(value)],
    der.derSequence
  );

const caExtensions = () =>
  der.derContext(3)([
    der.derSequence([
      derExtension({
        oid: OID_BASIC_CONSTRAINTS,
        critical: true,
        value: der.derSequence([DER_BOOL_TRUE]),
      }),
      derExtension({
        oid: OID_KEY_USAGE,
        critical: true,
        value: der.derTag(0x03)(Buffer.from([0x01, 0x06])),
      }),
    ]),
  ]);

const leafSubjectForDomains = pipe(
  first,
  switchCase(
    and(
      isString,
      pipe((d) => Buffer.byteLength(d, "utf8"), gte(MAX_CN_BYTES))
    ),
    nameForCn,
    pipe(() => [], der.derSequence)
  )
);

const leafExtensionsForDomains = (domains) =>
  der.derContext(3)([
    der.derSequence([
      derExtension({
        oid: OID_BASIC_CONSTRAINTS,
        critical: true,
        value: der.derSequence([]),
      }),
      derExtension({
        oid: OID_KEY_USAGE,
        critical: true,
        value: der.derTag(0x03)(Buffer.from([0x05, 0xa0])),
      }),
      derExtension({
        oid: OID_EXT_KEY_USAGE,
        value: der.derSequence([der.derOid(OID_SERVER_AUTH)]),
      }),
      derExtension({
        oid: der.OID_SAN,
        value: pipe(domains, map(der.derDnsName), der.derSequence),
      }),
    ]),
  ]);

const signCertificatePem = ({
  issuer,
  subject,
  spkiDer,
  extensions,
  signingKey,
  validityDays,
}) =>
  pipe(
    randomSerialDer,
    (serial) => [
      DER_VERSION_V3,
      serial,
      DER_ECDSA_SHA384_ALG,
      issuer,
      validityDer(validityDays),
      subject,
      spkiDer,
      extensions,
    ],
    der.derSequence,
    (tbs) => [
      tbs,
      DER_ECDSA_SHA384_ALG,
      der.derBitString(sign("sha384", tbs, signingKey)),
    ],
    der.derSequence,
    der.derToPem("CERTIFICATE")
  )();

const createTestCa = () =>
  pipe(
    CA_COMMON_NAME,
    all({ caKey: generateAccountKey, issuer: nameForCn }),
    assign({
      caCertPem: pipe(
        all({
          issuer: get("issuer"),
          subject: get("issuer"),
          spkiDer: pipe(
            get("caKey.publicKey"),
            callProp("export", { type: "spki", format: "der" })
          ),
          extensions: caExtensions,
          signingKey: get("caKey.privateKey"),
          validityDays: () => 3650,
        }),
        signCertificatePem
      ),
    })
  );

// --- JWS verification & HTTP response helpers ---

const mintNonce = (state) =>
  pipe(
    16,
    randomBytes,
    callProp("toString", "base64url"),
    tap((nonce) => state.nonces.add(nonce))
  );

const writeResponse = ({ state, status, headers, body = "" }) =>
  pipe(
    tap(
      pipe(
        all({
          res: identity,
          headers: () => ({ "Replay-Nonce": mintNonce(state), ...headers }),
        }),
        ({ res, headers: resHeaders }) => res.writeHead(status, resHeaders)
      )
    ),
    tap(callProp("end", body))
  );

const sendResult = ({ state, result: { status, headers = {}, body = "" } }) =>
  writeResponse({
    state,
    status,
    headers: { "Content-Type": "application/json", ...headers },
    body: pipe(body, unless(isString, JSON.stringify)),
  });

const sendNewNonce = (state) =>
  writeResponse({
    state,
    status: 200,
    headers: { "Cache-Control": "no-store" },
  });

const sendProblem = ({ state, err }) =>
  writeResponse({
    state,
    status: err.status ?? 500,
    headers: { "Content-Type": "application/problem+json" },
    body: JSON.stringify({
      type: err.type ?? `${ACME_ERR}serverInternal`,
      detail: err.detail ?? err.message,
    }),
  });

const isJwsEnvelope = and(
  isPlainObject,
  pipe(get("protected"), isString),
  pipe(get("payload"), isString),
  pipe(get("signature"), isString)
);

const decodeProtectedHeader = tryCatch(
  pipe(
    get("protected"),
    (b64) => Buffer.from(b64, "base64url").toString("utf8"),
    JSON.parse
  ),
  failAcme(400, "malformed", "Invalid JWS protected header.")
);

const decodeJwsPayload = tryCatch(
  pipe(
    get("payload"),
    switchCase(
      isEmpty,
      "",
      pipe((b64) => Buffer.from(b64, "base64url").toString("utf8"), JSON.parse)
    )
  ),
  failAcme(400, "malformed", "Invalid JWS payload.")
);

const verifyJwsKey = (state) =>
  switchCase(
    and(pipe(get("header.kid"), Boolean), pipe(get("header.jwk"), Boolean)),
    failAcme(400, "malformed", "JWS header cannot contain both kid and jwk."),
    and(
      pipe(get("header.kid"), not(Boolean)),
      pipe(get("header.jwk"), not(Boolean))
    ),
    failAcme(400, "malformed", "JWS header must contain either kid or jwk."),
    pipe(get("header.kid"), Boolean),
    pipe(
      assign({
        account: pipe(
          get("header.kid"),
          (kid) => state.accountsByUrl.get(kid),
          unless(
            Boolean,
            failAcme(400, "accountDoesNotExist", "Account not found.")
          )
        ),
      }),
      assign({
        publicKey: get("account.publicKey"),
        thumbprint: get("account.thumbprint"),
      })
    ),
    switchCase(
      pipe(get("header.jwk"), and(isPlainObject, not(hasPrivateJwkField))),
      tryCatch(
        pipe(
          assign({ publicKey: pipe(get("header.jwk"), jwkToPublicKey) }),
          assign({ thumbprint: pipe(get("publicKey"), thumbprintOf) })
        ),
        failAcme(400, "badPublicKey", "Invalid JWK in JWS header.")
      ),
      failAcme(400, "badPublicKey", "JWK must be a public key object.")
    )
  );

const verifyJwsSignature = ({ jws, header, publicKey }) =>
  pipe(
    header,
    get("alg"),
    mapGet(VERIFY_SPECS),
    switchCase(
      callProp("matchesKey", publicKey),
      (spec) =>
        verify(
          spec.hash,
          Buffer.from(`${jws.protected}.${jws.payload}`),
          spec.verifyKey(publicKey),
          Buffer.from(jws.signature, "base64url")
        ),
      failAcme(
        400,
        "badPublicKey",
        "JWS key does not match signature algorithm."
      )
    ),
    unless(Boolean, failAcme(400, "malformed", "Invalid JWS signature."))
  );

const parseAndVerifyJws =
  (state) =>
  ({ rawBody, requestUrl }) =>
    pipe(
      rawBody,
      tryCatch(
        JSON.parse,
        failAcme(400, "malformed", "Request body is not valid JSON.")
      ),
      unless(isJwsEnvelope, failAcme(400, "malformed", "Invalid JWS body.")),
      (jws) => ({ jws, requestUrl }),
      assign({ header: pipe(get("jws"), decodeProtectedHeader) }),
      unless(
        and(pipe(get("header.nonce"), isString), ({ header }) =>
          state.nonces.delete(header.nonce)
        ),
        failAcme(400, "badNonce", "Invalid or expired Replay-Nonce.")
      ),
      unless(
        eq(get("header.url"), requestUrl),
        failAcme(
          400,
          "unauthorized",
          "JWS header url does not match request URL."
        )
      ),
      unless(
        pipe(get("header.alg"), isIn(SUPPORTED_ALGS)),
        failAcme(
          400,
          "badSignatureAlgorithm",
          "Unsupported JWS signature algorithm."
        )
      ),
      verifyJwsKey(state),
      tap(verifyJwsSignature),
      assign({ payload: pipe(get("jws"), decodeJwsPayload) }),
      pick(["header", "payload", "account", "publicKey", "thumbprint"])
    );

// --- ACME endpoint handlers ---

const directoryBodyOf = pipe(
  get("baseUrl"),
  all({
    newNonce: append("/new-nonce"),
    newAccount: append("/new-account"),
    newOrder: append("/new-order"),
    revokeCert: append("/revoke-cert"),
  })
);

const requireKidAccount = unless(
  get("account"),
  failAcme(400, "malformed", "Endpoint requires account kid authentication.")
);

const requireAccountOwner = (ownerPath) =>
  unless(
    (ctx) => pipe(ctx, eq(get(ownerPath), ctx.account.url)),
    failAcme(403, "unauthorized", "Account does not own this resource.")
  );

const requirePostAsGet = switchCase(
  eq(get("payload"), ""),
  identity,
  failAcme(400, "malformed", "Endpoint requires POST-as-GET empty payload.")
);

const createNewAccount =
  (state) =>
  ({ payload, publicKey, thumbprint }) =>
    pipe(
      payload,
      all({
        url: () => `${state.baseUrl}/acct/${(state.accountSeq += 1)}`,
        status: () => "valid",
        contact: get("contact", []),
        publicKey: () => publicKey,
        thumbprint: () => thumbprint,
      }),
      tap((acct) => state.accountsByThumbprint.set(thumbprint, acct)),
      tap((acct) => state.accountsByUrl.set(acct.url, acct))
    );

const accountResponse = (status) =>
  all({
    status: () => status,
    headers: all({ Location: get("url") }),
    body: pick(["status", "contact"]),
  });

const handleNewAccount = (state) =>
  switchCase(
    get("account"),
    failAcme(400, "malformed", "newAccount requires JWK, not kid."),
    pipe(get("payload"), not(isPlainObject)),
    failAcme(400, "malformed", "newAccount requires a JSON object payload."),
    pipe(
      assign({
        existing: pipe(get("thumbprint"), (t) =>
          state.accountsByThumbprint.get(t)
        ),
      }),
      switchCase(
        get("existing"),
        pipe(get("existing"), accountResponse(200)),
        get("payload.onlyReturnExisting"),
        failAcme(400, "accountDoesNotExist", "Account does not exist."),
        pipe(
          assign({ created: createNewAccount(state) }),
          pipe(get("created"), accountResponse(201))
        )
      )
    )
  );

const createAuthzForIdentifier =
  (state) =>
  ({ orderUrl, accountUrl, identifier }) =>
    pipe(
      state,
      all({
        authzPath: (s) => `/authz/${(s.authzSeq += 1)}`,
        challengePath: (s) => `/challenge/${s.authzSeq}`,
        token: () => randomBytes(24).toString("base64url"),
      }),
      ({ authzPath, challengePath, token }) => ({
        authzPath,
        authzUrl: `${state.baseUrl}${authzPath}`,
        challengePath,
        challenge: {
          type: "http-01",
          url: `${state.baseUrl}${challengePath}`,
          status: "pending",
          token,
        },
      }),
      assign({
        authz: ({ challenge }) => ({
          status: "pending",
          identifier,
          challenges: [challenge],
        }),
      }),
      tap(({ authzPath, authz, challengePath, challenge }) =>
        pipe(
          state,
          tap((s) => s.authzs.set(authzPath, { authz, orderUrl, accountUrl })),
          tap((s) =>
            s.challenges.set(challengePath, {
              challenge,
              authzPath,
              orderUrl,
              accountUrl,
            })
          )
        )
      ),
      get("authzUrl")
    );

const isValidIdentifier = and(
  isPlainObject,
  eq(get("type"), "dns"),
  pipe(get("value"), and(isString, not(isEmpty)))
);

const handleNewOrder = (state) =>
  pipe(
    requireKidAccount,
    unless(
      pipe(get("payload.identifiers"), and(Array.isArray, not(isEmpty))),
      failAcme(400, "malformed", "Order requires non-empty identifiers array.")
    ),
    unless(
      pipe(get("payload.identifiers"), every(isValidIdentifier)),
      failAcme(
        400,
        "unsupportedIdentifier",
        "Order identifiers must be non-empty DNS names."
      )
    ),
    ({ payload, account }) =>
      pipe(
        state,
        (s) => `/order/${(s.orderSeq += 1)}`,
        (orderPath) => ({
          orderPath,
          orderUrl: `${state.baseUrl}${orderPath}`,
        }),
        assign({
          authorizations: ({ orderUrl }) =>
            pipe(
              payload,
              get("identifiers"),
              map(
                pipe(
                  all({
                    orderUrl,
                    accountUrl: () => account.url,
                    identifier: identity,
                  }),
                  createAuthzForIdentifier(state)
                )
              )
            ),
        }),
        assign({
          order: ({ orderPath, authorizations }) => ({
            status: "pending",
            identifiers: payload.identifiers,
            authorizations,
            finalize: `${state.baseUrl}${orderPath}${FINALIZE_SUFFIX}`,
          }),
        }),
        tap(({ orderPath, order, authorizations }) =>
          state.orders.set(orderPath, {
            order,
            accountUrl: account.url,
            authzPaths: pipe(
              authorizations,
              map((u) => new URL(u).pathname)
            ),
          })
        ),
        ({ orderUrl, order }) => ({
          status: 201,
          headers: { Location: orderUrl },
          body: order,
        })
      )
  );

const serializeChallenge = switchCase(
  get("error"),
  pick(["type", "url", "status", "token", "error"]),
  pick(["type", "url", "status", "token"])
);

const validateHttp01 =
  (state) =>
  ({ challenge, identifier, account }) =>
    pipe(
      challenge,
      all({
        expected: pipe(get("token"), append(`.${account.thumbprint}`)),
        url: pipe(
          get("token"),
          prepend(
            `http://${formatHost(state.httpHost)}:${
              state.httpPort
            }/.well-known/acme-challenge/`
          )
        ),
      }),
      tryCatch(
        ({ url, expected }) =>
          pipe(
            url,
            (targetUrl) =>
              state.fetch(targetUrl, { headers: { Host: identifier.value } }),
            switchCase(
              eq(get("status"), 200),
              pipe(
                callProp("text"),
                callProp("trim"),
                switchCase(
                  eq(expected),
                  () => ({ ok: true }),
                  (actual) => ({
                    ok: false,
                    detail: `Wrong HTTP-01 response body (${actual.length} bytes).`,
                  })
                )
              ),
              (response) => ({
                ok: false,
                detail: `HTTP-01 responder returned HTTP ${response.status}.`,
              })
            )
          ),
        (err) => ({
          ok: false,
          detail: `HTTP-01 request failed: ${err.message}`,
        })
      )
    );

const setOrderStatus =
  (state) =>
  ({ orderPath, status }) =>
    pipe(
      orderPath,
      (p) => state.orders.get(p),
      set("order.status", () => status),
      tap((updated) => state.orders.set(orderPath, updated))
    );

const updateOrderAfterChallenge = (state) =>
  pipe(
    assign({
      updatedChallenge: switchCase(
        get("result.ok"),
        pipe(get("challengeEntry.challenge"), set("status", "valid")),
        ({ challengeEntry, result }) =>
          pipe(
            challengeEntry,
            get("challenge"),
            assign({
              status: () => "invalid",
              error: () => ({
                type: `${ACME_ERR}unauthorized`,
                detail: result.detail,
              }),
            })
          )
      ),
    }),
    assign({
      updatedChallengeEntry: ({ challengeEntry, updatedChallenge }) =>
        pipe(challengeEntry, assign({ challenge: () => updatedChallenge })),
      updatedAuthzEntry: ({ authzEntry, updatedChallenge }) =>
        pipe(
          authzEntry,
          assign({
            authz: pipe(
              get("authz"),
              assign({
                status: () => updatedChallenge.status,
                challenges: () => [updatedChallenge],
              })
            ),
          })
        ),
    }),
    tap(({ challengePath, updatedChallengeEntry }) =>
      state.challenges.set(challengePath, updatedChallengeEntry)
    ),
    tap(({ challengeEntry, updatedAuthzEntry }) =>
      state.authzs.set(challengeEntry.authzPath, updatedAuthzEntry)
    ),
    tap(({ challengeEntry, result }) =>
      pipe(
        challengeEntry,
        get("orderUrl"),
        (u) => new URL(u).pathname,
        (orderPath) => ({
          orderPath,
          orderEntry: state.orders.get(orderPath),
        }),
        tap(({ orderPath, orderEntry }) =>
          pipe(
            orderEntry,
            get("authzPaths"),
            every(
              pipe((p) => state.authzs.get(p), eq(get("authz.status"), "valid"))
            ),
            switchCase(
              Boolean,
              pipe(
                () => ({ orderPath, status: "ready" }),
                setOrderStatus(state)
              ),
              unless(
                () => result.ok,
                pipe(
                  () => ({ orderPath, status: "invalid" }),
                  setOrderStatus(state)
                )
              )
            )
          )
        )
      )
    ),
    get("updatedChallengeEntry")
  );

const handleChallenge = (state) =>
  pipe(
    requireKidAccount,
    assign({
      challengeEntry: pipe(get("pathname"), (p) => state.challenges.get(p)),
    }),
    requireAccountOwner("challengeEntry.accountUrl"),
    when(
      eq(get("challengeEntry.challenge.status"), "pending"),
      pipe(
        assign({
          authzEntry: pipe(get("challengeEntry.authzPath"), (p) =>
            state.authzs.get(p)
          ),
        }),
        assign({
          result: pipe(
            all({
              challenge: get("challengeEntry.challenge"),
              identifier: get("authzEntry.authz.identifier"),
              account: get("account"),
            }),
            validateHttp01(state)
          ),
        }),
        assign({
          challengeEntry: ({ pathname, challengeEntry, authzEntry, result }) =>
            pipe(
              {
                challengePath: pathname,
                challengeEntry,
                authzEntry,
                result,
              },
              updateOrderAfterChallenge(state)
            ),
        })
      )
    ),
    pipe(get("challengeEntry.challenge"), serializeChallenge, (body) => ({
      status: 200,
      body,
    }))
  );

const finalizeOrderPath = callProp("slice", 0, -FINALIZE_SUFFIX.length);

const handleFinalize = (state) =>
  pipe(
    requireKidAccount,
    assign({ orderPath: pipe(get("pathname"), finalizeOrderPath) }),
    assign({ orderEntry: pipe(get("orderPath"), (p) => state.orders.get(p)) }),
    requireAccountOwner("orderEntry.accountUrl"),
    unless(
      eq(get("orderEntry.order.status"), "ready"),
      failAcme(403, "orderNotReady", "Order is not ready for finalization.")
    ),
    assign({ spkiDer: pipe(get("payload.csr"), extractSpkiFromCsr) }),
    assign({
      leafPublicKey: pipe(get("spkiDer"), spkiToPublicKey),
      domains: pipe(get("orderEntry.order.identifiers"), pluck("value")),
    }),
    assign({
      certPath: () => `/cert/${(state.certSeq += 1)}`,
      leafPem: pipe(
        all({
          issuer: () => state.ca.issuer,
          subject: pipe(get("domains"), leafSubjectForDomains),
          spkiDer: get("spkiDer"),
          extensions: pipe(get("domains"), leafExtensionsForDomains),
          signingKey: () => state.ca.caKey.privateKey,
          validityDays: () => state.certValidityDays,
        }),
        signCertificatePem
      ),
    }),
    assign({ chainPem: ({ leafPem }) => `${leafPem}${state.ca.caCertPem}` }),
    tap(({ certPath, chainPem, leafPem, leafPublicKey, account }) =>
      pipe(
        leafPem,
        pemToLeafDerBase64Url,
        (leafDerB64) => ({
          certPath,
          chainPem,
          leafDerB64,
          accountUrl: account.url,
          publicKeyThumbprint: thumbprintOf(leafPublicKey),
          revoked: false,
        }),
        tap((record) => state.certsByUrl.set(certPath, record)),
        tap((record) => state.certsByDer.set(record.leafDerB64, record))
      )
    ),
    assign({
      orderEntry: ({ orderEntry, certPath }) =>
        pipe(
          orderEntry,
          assign({
            order: pipe(
              get("order"),
              assign({
                status: () => "valid",
                certificate: () => `${state.baseUrl}${certPath}`,
              })
            ),
          })
        ),
    }),
    tap(({ orderPath, orderEntry }) => state.orders.set(orderPath, orderEntry)),
    all({ status: () => 200, body: get("orderEntry.order") })
  );

const handleRevokeCert = (state) =>
  pipe(
    assign({
      certRecord: pipe(
        get("payload.certificate"),
        (derB64) => state.certsByDer.get(derB64),
        unless(Boolean, failAcme(404, "malformed", "Certificate not found."))
      ),
    }),
    when(
      get("certRecord.revoked"),
      failAcme(400, "alreadyRevoked", "Certificate has already been revoked.")
    ),
    unless(
      or(
        and(get("account"), (ctx) =>
          pipe(ctx, eq(get("certRecord.accountUrl"), ctx.account.url))
        ),
        (ctx) =>
          pipe(ctx, eq(get("certRecord.publicKeyThumbprint"), ctx.thumbprint))
      ),
      failAcme(
        403,
        "unauthorized",
        "JWK does not match certificate public key."
      )
    ),
    tap(
      pipe(
        get("certRecord"),
        set("revoked", true),
        tap((record) => state.certsByUrl.set(record.certPath, record)),
        tap((record) => state.certsByDer.set(record.leafDerB64, record))
      )
    ),
    () => ({ status: 200, body: "" })
  );

const handlePostAsGet = ({ lookup, toResult }) =>
  pipe(
    requireKidAccount,
    requirePostAsGet,
    assign({ entry: pipe(get("pathname"), lookup) }),
    requireAccountOwner("entry.accountUrl"),
    pipe(get("entry"), toResult)
  );

const dispatchPost = (state) =>
  switchCase(
    eq(get("pathname"), "/new-account"),
    handleNewAccount(state),
    eq(get("pathname"), "/new-order"),
    handleNewOrder(state),
    eq(get("pathname"), "/revoke-cert"),
    handleRevokeCert(state),
    pipe(get("pathname"), (p) => state.authzs.has(p)),
    handlePostAsGet({
      lookup: mapGet(state.authzs),
      toResult: (entry) => ({
        status: 200,
        headers: { "Retry-After": "0" },
        body: entry.authz,
      }),
    }),
    pipe(get("pathname"), (p) => state.challenges.has(p)),
    handleChallenge(state),
    pipe(get("pathname"), (p) => state.orders.has(p)),
    handlePostAsGet({
      lookup: mapGet(state.orders),
      toResult: (entry) => ({
        status: 200,
        headers: { "Retry-After": "0" },
        body: entry.order,
      }),
    }),
    and(
      pipe(get("pathname"), callProp("endsWith", FINALIZE_SUFFIX)),
      pipe(get("pathname"), finalizeOrderPath, (p) => state.orders.has(p))
    ),
    handleFinalize(state),
    pipe(get("pathname"), (p) => state.certsByUrl.has(p)),
    handlePostAsGet({
      lookup: mapGet(state.certsByUrl),
      toResult: (record) => ({
        status: 200,
        headers: { "Content-Type": "application/pem-certificate-chain" },
        body: record.chainPem,
      }),
    }),
    pipe(
      ({ pathname }) => ({
        status: 404,
        code: "malformed",
        detail: `Unknown ACME endpoint: ${pathname}`,
      }),
      acmeError,
      reject
    )
  );

const handlePost =
  (state) =>
  ({ req, res, pathname }) =>
    pipe(
      req,
      text,
      all({
        rawBody: identity,
        requestUrl: () => `${state.baseUrl}${pathname}`,
      }),
      parseAndVerifyJws(state),
      assign({ pathname: () => pathname }),
      dispatchPost(state),
      (result) => pipe(res, sendResult({ state, result }))
    );

const closeServer = (server) => () =>
  new Promise((resolveClose) =>
    pipe(
      server,
      tap(callProp("closeAllConnections")),
      tap(callProp("close", resolveClose))
    )
  );

const waitFor = (event) => (server) => once(server, event);

// Starts a local in-process RFC 8555 (ACME v2) test server supporting HTTP-01 without Docker
export const createAcmeServer = ({
  port = 0,
  host = DEFAULT_HOST,
  httpHost = DEFAULT_HOST,
  httpPort = 5002,
  certValidityDays = 90,
  fetch = globalThis.fetch,
} = {}) =>
  pipe(
    {
      host,
      httpHost,
      httpPort,
      certValidityDays,
      fetch,
      accountSeq: 0,
      orderSeq: 0,
      authzSeq: 0,
      certSeq: 0,
    },
    assign({
      nonces: () => new Set(),
      accountsByThumbprint: () => new Map(),
      accountsByUrl: () => new Map(),
      orders: () => new Map(),
      authzs: () => new Map(),
      challenges: () => new Map(),
      certsByUrl: () => new Map(),
      certsByDer: () => new Map(),
      ca: createTestCa,
      server: pipe(() => ({}), createHttpServer),
    }),
    tap(({ server }) => server.listen(port, host)),
    tap(pipe(get("server"), waitFor("listening"))),
    assign({
      baseUrl: pipe(
        get("server"),
        callProp("address"),
        get("port"),
        String,
        prepend(`http://${formatHost(host)}:`)
      ),
    }),
    tap((state) =>
      state.server.on("request", (req, res) =>
        pipe(
          { req, res },
          tryCatch(
            pipe(
              assign({
                pathname: ({ req: request }) =>
                  new URL(request.url, state.baseUrl).pathname,
              }),
              switchCase(
                and(
                  eq(get("req.method"), "GET"),
                  eq(get("pathname"), "/directory")
                ),
                pipe(
                  get("res"),
                  sendResult({
                    state,
                    result: { status: 200, body: directoryBodyOf(state) },
                  })
                ),
                and(
                  pipe(get("req.method"), isIn(["GET", "HEAD"])),
                  eq(get("pathname"), "/new-nonce")
                ),
                pipe(get("res"), sendNewNonce(state)),
                eq(get("req.method"), "POST"),
                handlePost(state),
                ({ res: response, pathname }) =>
                  pipe(
                    response,
                    sendProblem({
                      state,
                      err: acmeError({
                        status: 404,
                        code: "malformed",
                        detail: `Not found: ${pathname}`,
                      }),
                    })
                  )
              )
            ),
            (err, { res: response }) =>
              pipe(response, sendProblem({ state, err }))
          )
        )
      )
    ),
    all({
      url: get("baseUrl"),
      directoryUrl: pipe(get("baseUrl"), append("/directory")),
      port: pipe(get("server"), callProp("address"), get("port")),
      caCertPem: get("ca.caCertPem"),
      server: get("server"),
      close: pipe(get("server"), closeServer),
    })
  );
