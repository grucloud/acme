import rubico from "rubico";
import callProp from "rubico/x/callProp.js";
import identity from "rubico/x/identity.js";
import isEmpty from "rubico/x/isEmpty.js";
import isIn from "rubico/x/isIn.js";
import isObject from "rubico/x/isObject.js";
import isString from "rubico/x/isString.js";
import { signJws } from "./crypto.js";

const { all, and, assign, eq, get, gt, not, or, pick, pipe, switchCase, tap, tryCatch } = rubico;

const BAD_NONCE_TYPE = "urn:ietf:params:acme:error:badNonce";
const DEFAULT_TIMEOUT_MS = 30000;

const reject = (error) => Promise.reject(error);

export const originOf = tryCatch(
  (rawUrl) => new URL(rawUrl).origin,
  () => undefined,
);

const isLoopbackHost = isIn(["127.0.0.1", "localhost", "::1", "[::1]"]);

export const validateUrl = ({ allowedOrigin, allowInsecureHttp = false } = {}) =>
  pipe([
    tryCatch(
      (rawUrl) => new URL(rawUrl),
      (_err, rawUrl) => reject(new Error(`Invalid ACME URL: ${rawUrl}`)),
    ),
    switchCase([
      and([
        or([
          eq(get("protocol"), "https:"),
          and([
            eq(get("protocol"), "http:"),
            or([() => allowInsecureHttp, pipe([get("hostname"), isLoopbackHost])]),
          ]),
        ]),
        or([() => !allowedOrigin, eq(get("origin"), allowedOrigin)]),
      ]),
      get("href"),
      (parsed) =>
        reject(
          new Error(
            allowedOrigin && parsed.origin !== allowedOrigin
              ? `Refusing cross-origin ACME URL ${parsed.href} (expected origin ${allowedOrigin})`
              : `Refusing insecure non-HTTPS ACME URL: ${parsed.href}`,
          ),
        ),
    ]),
  ]);

const headersOf = pipe([get("headers"), Object.fromEntries]);

const isTextType = or([
  callProp("includes", "application/pem-certificate-chain"),
  callProp("includes", "text/"),
]);

const parseBody = switchCase([
  pipe([get("text"), isEmpty]),
  () => null,
  pipe([get("contentType"), isTextType]),
  get("text"),
  pipe([get("text"), tryCatch(JSON.parse, (_err, raw) => raw)]),
]);

const normalizeErrorBody = switchCase([
  isObject,
  identity,
  and([isString, not(isEmpty)]),
  (body) => ({ detail: body }),
  () => ({}),
]);

const acmeErrorOf = ({ status, ...result }) =>
  pipe(result, [
    get("body"),
    normalizeErrorBody,
    assign({
      message: get("detail", `ACME request failed with status ${status}`),
    }),
    ({ message, type, detail, subproblems }) =>
      Object.assign(new Error(message), { status, type, detail, subproblems }),
  ]);

const readResponse = pipe([
  all({
    ok: get("ok"),
    status: get("status"),
    headers: headersOf,
    text: callProp("text"),
  }),
  assign({ contentType: get("headers.content-type", "") }),
  assign({ body: parseBody }),
  pick(["ok", "status", "headers", "body"]),
]);

const fetchJson = ({ fetch, timeoutMs, allowInsecureHttp }) =>
  pipe([
    validateUrl({ allowInsecureHttp }),
    (url) =>
      fetch(url, {
        headers: { Accept: "application/json" },
        redirect: "error",
        signal: AbortSignal.timeout(timeoutMs),
      }),
  ]);

const fetchHead = ({ fetch, timeoutMs, allowedOrigin, allowInsecureHttp }) =>
  pipe([
    validateUrl({ allowedOrigin, allowInsecureHttp }),
    (url) =>
      fetch(url, {
        method: "HEAD",
        redirect: "error",
        signal: AbortSignal.timeout(timeoutMs),
      }),
  ]);

// Fetches the RFC 8555 ACME directory document
export const fetchDirectory = ({
  directoryUrl,
  fetch = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  allowInsecureHttp = false,
}) =>
  pipe(
    directoryUrl,
    [
      fetchJson({ fetch, timeoutMs, allowInsecureHttp }),
      switchCase([
        get("ok"),
        callProp("json"),
        (response) => reject(new Error(`Failed to fetch ACME directory (${response.status})`)),
      ]),
    ],
  );

// Creates a stateful ACME HTTP transport backed by closures (no classes)
export const createTransport = ({
  directory,
  fetch = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  allowedOrigin,
  allowInsecureHttp = false,
}) => {
  const effectiveOrigin = allowedOrigin ?? originOf(directory?.newNonce);
  const state = { nonces: [] };

  const consumeCachedNonce = (target) => target.nonces.shift() ?? "";

  const saveNonce = tap.if(
    get("replay-nonce"),
    (headers) => {
      state.nonces.push(headers["replay-nonce"]);
    },
  );

  const fetchFreshNonce = () =>
    pipe(
      directory,
      [
        get("newNonce"),
        fetchHead({ fetch, timeoutMs, allowedOrigin: effectiveOrigin, allowInsecureHttp }),
        switchCase([
          get("ok"),
          pipe([
            headersOf,
            get("replay-nonce", ""),
            switchCase([
              not(isEmpty),
              identity,
              () => reject(new Error("ACME server did not return a Replay-Nonce header.")),
            ]),
          ]),
          (response) => reject(new Error(`Failed to fetch ACME nonce (${response.status})`)),
        ]),
      ],
    );

  const getNonce = pipe([
    consumeCachedNonce,
    switchCase([
      not(isEmpty),
      identity,
      fetchFreshNonce,
    ]),
  ]);

  const signedPost = ({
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
      [
        switchCase([
          or([() => useJwk, () => Boolean(accountUrl)]),
          identity,
          () => reject(new Error("accountUrl is required for authenticated ACME requests.")),
        ]),
        validateUrl({ allowedOrigin: effectiveOrigin, allowInsecureHttp }),
        (validUrl) =>
          pipe(
            state,
            [
              getNonce,
              (nonce) => signJws({ payload, url: validUrl, nonce, accountKey, accountUrl }),
              (jws) =>
                fetch(validUrl, {
                  method: "POST",
                  headers: {
                    "Content-Type": "application/jose+json",
                    Accept: accept,
                  },
                  body: JSON.stringify(jws),
                  redirect: "error",
                  signal: AbortSignal.timeout(timeoutMs),
                }),
              readResponse,
              tap(pipe([get("headers"), saveNonce])),
              switchCase([
                get("ok"),
                pick(["status", "headers", "body"]),
                and([
                  eq(get("body.type"), BAD_NONCE_TYPE),
                  gt(retries, 0),
                ]),
                () =>
                  signedPost({
                    url: validUrl,
                    payload,
                    accountKey,
                    accountUrl,
                    useJwk,
                    accept,
                    retries: retries - 1,
                  }),
                pipe([acmeErrorOf, reject]),
              ]),
            ],
          ),
      ],
    );

  return { getNonce: () => getNonce(state), signedPost };
};
