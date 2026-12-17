import rubico from "rubico";
import callProp from "rubico/x/callProp.js";
import identity from "rubico/x/identity.js";
import isEmpty from "rubico/x/isEmpty.js";
import isIn from "rubico/x/isIn.js";
import isString from "rubico/x/isString.js";
import size from "rubico/x/size.js";
import unless from "rubico/x/unless.js";
import when from "rubico/x/when.js";
import { isBase64UrlToken, isPlainObject, signJws } from "./crypto.js";

const {
  all,
  and,
  assign,
  eq,
  get,
  gt,
  gte,
  not,
  or,
  pick,
  pipe,
  switchCase,
  tap,
  tryCatch,
} = rubico;

const BAD_NONCE_TYPE = "urn:ietf:params:acme:error:badNonce";
const DEFAULT_TIMEOUT_MS = 30000;
const DEFAULT_MAX_RESPONSE_BYTES = 1048576;
const MAX_CACHED_NONCES = 32;

export const writeHead = (res, status) => (headers) =>
  res.writeHead(status, headers);
export const end = (res) => (body) => res.end(body);

const reject = (error) => Promise.reject(error);

const isHttpProtocol = isIn(["http:", "https:"]);
const isLoopbackHost = isIn(["127.0.0.1", "localhost", "::1", "[::1]"]);

export const originOf = tryCatch(
  pipe(
    (rawUrl) => new URL(rawUrl),
    switchCase([
      pipe(get("protocol"), isHttpProtocol),
      get("origin"),
      () => undefined,
    ])
  ),
  () => undefined
);

const hasNoCredentials = and([
  pipe(get("username"), isEmpty),
  pipe(get("password"), isEmpty),
]);

const urlErrorOf = ({ allowedOrigin }) =>
  switchCase([
    not(hasNoCredentials),
    (parsed) =>
      new Error(
        `Refusing ACME URL with embedded credentials: ${parsed.origin}`
      ),
    and([() => Boolean(allowedOrigin), not(eq(get("origin"), allowedOrigin))]),
    (parsed) =>
      new Error(
        `Refusing cross-origin ACME URL ${parsed.href} (expected origin ${allowedOrigin})`
      ),
    (parsed) =>
      new Error(`Refusing insecure non-HTTPS ACME URL: ${parsed.href}`),
  ]);

export const validateUrl = ({
  allowedOrigin,
  allowInsecureHttp = false,
} = {}) =>
  pipe(
    tryCatch(
      (rawUrl) => new URL(rawUrl),
      (_err, rawUrl) => reject(new Error(`Invalid ACME URL: ${rawUrl}`))
    ),
    switchCase([
      and([
        hasNoCredentials,
        or([
          eq(get("protocol"), "https:"),
          and([
            eq(get("protocol"), "http:"),
            or([
              () => allowInsecureHttp,
              pipe(get("hostname"), isLoopbackHost),
            ]),
          ]),
        ]),
        or([not(() => allowedOrigin), eq(get("origin"), allowedOrigin)]),
      ]),
      get("href"),
      pipe(urlErrorOf({ allowedOrigin }), reject),
    ])
  );

const headersOf = pipe(get("headers"), Object.fromEntries);

const cancelReader = tryCatch(callProp("cancel"), () => undefined);

const readChunks = ({ reader, maxBytes, chunks = [], total = 0 }) =>
  pipe(
    reader,
    callProp("read"),
    switchCase([
      get("done"),
      () => Buffer.concat(chunks).toString("utf8"),
      pipe(
        get("value"),
        Buffer.from,
        (buf) => ({ buf, nextTotal: total + buf.length }),
        switchCase([
          pipe(get("nextTotal"), gt(identity, maxBytes)),
          () =>
            pipe(reader, cancelReader, () =>
              reject(
                new Error(
                  `ACME response body exceeds maximum size of ${maxBytes} bytes.`
                )
              )
            ),
          ({ buf, nextTotal }) =>
            readChunks({
              reader,
              maxBytes,
              chunks: [...chunks, buf],
              total: nextTotal,
            }),
        ])
      ),
    ])
  );

const readStreamLimit = (maxBytes) =>
  pipe(
    callProp("getReader"),
    tryCatch(
      (reader) => readChunks({ reader, maxBytes }),
      (error, reader) => pipe(reader, cancelReader, () => reject(error))
    )
  );

const readBodyText = (maxBytes = DEFAULT_MAX_RESPONSE_BYTES) =>
  switchCase([
    pipe(get("body"), get("getReader"), Boolean),
    pipe(get("body"), readStreamLimit(maxBytes)),
    pipe(
      callProp("text"),
      switchCase([
        pipe((txt) => Buffer.byteLength(txt, "utf8"), gt(identity, maxBytes)),
        () =>
          reject(
            new Error(
              `ACME response body exceeds maximum size of ${maxBytes} bytes.`
            )
          ),
        identity,
      ])
    ),
  ]);

const isTextType = or([
  callProp("includes", "application/pem-certificate-chain"),
  callProp("includes", "text/"),
]);

const parseBody = switchCase([
  pipe(get("text"), isEmpty),
  () => null,
  pipe(get("contentType"), callProp("toLowerCase"), isTextType),
  get("text"),
  pipe(
    get("text"),
    tryCatch(JSON.parse, (_err, raw) => raw)
  ),
]);

const normalizeErrorBody = switchCase([
  isPlainObject,
  identity,
  and([isString, not(isEmpty)]),
  (body) => ({ detail: body }),
  () => ({}),
]);

const acmeErrorOf = ({ status, ...result }) =>
  pipe(
    result,
    get("body"),
    normalizeErrorBody,
    assign({
      message: get("detail", `ACME request failed with status ${status}`),
    }),
    ({ message, type, detail, subproblems }) =>
      Object.assign(new Error(message), { status, type, detail, subproblems })
  );

const readResponse = (maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES) =>
  pipe(
    all({
      ok: get("ok"),
      status: get("status"),
      headers: headersOf,
      text: readBodyText(maxResponseBytes),
    }),
    assign({ contentType: get("headers.content-type", "") }),
    assign({ body: parseBody }),
    pick(["ok", "status", "headers", "body"])
  );

const fetchJson = ({ fetch, timeoutMs, allowInsecureHttp }) =>
  pipe(validateUrl({ allowInsecureHttp }), (url) =>
    fetch(url, {
      headers: { Accept: "application/json" },
      redirect: "error",
      signal: AbortSignal.timeout(timeoutMs),
    })
  );

const fetchHead = ({ fetch, timeoutMs, allowedOrigin, allowInsecureHttp }) =>
  pipe(validateUrl({ allowedOrigin, allowInsecureHttp }), (url) =>
    fetch(url, {
      method: "HEAD",
      redirect: "error",
      signal: AbortSignal.timeout(timeoutMs),
    })
  );

// Fetches the RFC 8555 ACME directory document
export const fetchDirectory = ({
  directoryUrl,
  fetch = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
  allowInsecureHttp = false,
}) =>
  pipe(
    directoryUrl,
    fetchJson({ fetch, timeoutMs, allowInsecureHttp }),
    readResponse(maxResponseBytes),
    switchCase([
      and([get("ok"), pipe(get("body"), isPlainObject)]),
      get("body"),
      not(get("ok")),
      (response) =>
        reject(
          new Error(`Failed to fetch ACME directory (${response.status})`)
        ),
      () =>
        reject(
          new Error("ACME directory response was not a valid JSON object.")
        ),
    ])
  );

const requireOrigin = (effectiveOrigin) =>
  unless(
    () => Boolean(effectiveOrigin),
    () =>
      reject(
        new Error("Invalid ACME directory: missing valid newNonce origin.")
      )
  );

const consumeCachedNonce = (target) => target.nonces.pop() ?? "";

const clearCachedNonces = (state) => () => (state.nonces.length = 0);

const pushNonce = (state) => (nonce) =>
  pipe(
    state,
    get("nonces"),
    tap.if(gte(size, MAX_CACHED_NONCES), callProp("shift")),
    callProp("push", nonce)
  );

const saveNonce = (state) =>
  switchCase([
    pipe(get("replay-nonce", ""), isEmpty),
    identity,
    pipe(get("replay-nonce"), isBase64UrlToken),
    tap(pipe(get("replay-nonce"), pushNonce(state))),
    () =>
      reject(
        new Error("ACME server returned a malformed Replay-Nonce header.")
      ),
  ]);

const makeFetchFreshNonce =
  ({ directory, fetch, timeoutMs, effectiveOrigin, allowInsecureHttp }) =>
  () =>
    pipe(
      directory,
      requireOrigin(effectiveOrigin),
      get("newNonce"),
      fetchHead({
        fetch,
        timeoutMs,
        allowedOrigin: effectiveOrigin,
        allowInsecureHttp,
      }),
      switchCase([
        get("ok"),
        pipe(
          headersOf,
          get("replay-nonce", ""),
          switchCase([
            isBase64UrlToken,
            identity,
            () =>
              reject(
                new Error(
                  "ACME server returned a missing or malformed Replay-Nonce header."
                )
              ),
          ])
        ),
        (response) =>
          reject(new Error(`Failed to fetch ACME nonce (${response.status})`)),
      ])
    );

const makeGetNonce = (cfg) =>
  pipe(
    requireOrigin(cfg.effectiveOrigin),
    consumeCachedNonce,
    when(isEmpty, makeFetchFreshNonce(cfg))
  );

const runSignedPost =
  (cfg) =>
  ({
    url,
    payload,
    accountKey,
    accountUrl,
    useJwk = false,
    accept = "application/json",
    retries = 3,
  }) =>
    pipe(
      url,
      requireOrigin(cfg.effectiveOrigin),
      switchCase([
        or([() => useJwk, () => Boolean(accountUrl)]),
        identity,
        () =>
          reject(
            new Error("accountUrl is required for authenticated ACME requests.")
          ),
      ]),
      tap(
        when(
          () => Boolean(accountUrl),
          () =>
            pipe(
              accountUrl,
              validateUrl({
                allowedOrigin: cfg.effectiveOrigin,
                allowInsecureHttp: cfg.allowInsecureHttp,
              })
            )
        )
      ),
      validateUrl({
        allowedOrigin: cfg.effectiveOrigin,
        allowInsecureHttp: cfg.allowInsecureHttp,
      }),
      (validUrl) =>
        pipe(
          cfg,
          get("state"),
          cfg.getNonce,
          (nonce) =>
            signJws({ payload, url: validUrl, nonce, accountKey, accountUrl }),
          (jws) =>
            cfg.fetch(validUrl, {
              method: "POST",
              headers: {
                "Content-Type": "application/jose+json",
                Accept: accept,
              },
              body: JSON.stringify(jws),
              redirect: "error",
              signal: AbortSignal.timeout(cfg.timeoutMs),
            }),
          readResponse(cfg.maxResponseBytes),
          tap.if(
            eq(get("body.type"), BAD_NONCE_TYPE),
            clearCachedNonces(cfg.state)
          ),
          tap(pipe(get("headers"), saveNonce(cfg.state))),
          switchCase([
            get("ok"),
            pick(["status", "headers", "body"]),
            and([eq(get("body.type"), BAD_NONCE_TYPE), gt(retries, 0)]),
            () =>
              runSignedPost(cfg)({
                url: validUrl,
                payload,
                accountKey,
                accountUrl,
                useJwk,
                accept,
                retries: retries - 1,
              }),
            pipe(acmeErrorOf, reject),
          ])
        )
    );

// Creates a stateful ACME HTTP transport backed by closures (no classes)
export const createTransport = ({
  directory,
  fetch = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
  allowedOrigin,
  allowInsecureHttp = false,
}) =>
  pipe(
    directory,
    all({
      directory: identity,
      fetch: () => fetch,
      timeoutMs: () => timeoutMs,
      maxResponseBytes: () => maxResponseBytes,
      allowInsecureHttp: () => allowInsecureHttp,
      effectiveOrigin: () => allowedOrigin ?? originOf(directory?.newNonce),
      state: () => ({ nonces: [] }),
    }),
    assign({ getNonce: makeGetNonce }),
    (cfg) => ({
      getNonce: () => cfg.getNonce(cfg.state),
      signedPost: runSignedPost(cfg),
    })
  );
