import rubico from "rubico";
import callProp from "rubico/x/callProp.js";
import identity from "rubico/x/identity.js";
import isEmpty from "rubico/x/isEmpty.js";
import { signJws } from "./crypto.js";

const { all, and, assign, eq, get, gt, not, or, pick, pipe, switchCase, tap, tryCatch } = rubico;

const BAD_NONCE_TYPE = "urn:ietf:params:acme:error:badNonce";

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

const acmeErrorOf = ({ status, ...result }) =>
  pipe(result, [
    get("body", {}),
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

const reject = (error) => Promise.reject(error);
const fetchJson = (fetch) => (url) => fetch(url, { headers: { Accept: "application/json" } });
const fetchHead = (fetch) => (url) => fetch(url, { method: "HEAD" });

// Fetches the RFC 8555 ACME directory document
export const fetchDirectory = ({ directoryUrl, fetch = globalThis.fetch }) =>
  pipe(
    directoryUrl,
    [
      fetchJson(fetch),
      switchCase([
        get("ok"),
        callProp("json"),
        (response) => reject(new Error(`Failed to fetch ACME directory (${response.status})`)),
      ]),
    ],
  );

// Creates a stateful ACME HTTP transport backed by closures (no classes)
export const createTransport = ({ directory, fetch = globalThis.fetch }) => {
  const state = { nonce: "" };

  const consumeCachedNonce = (target) => {
    const cached = target.nonce;
    target.nonce = "";
    return cached;
  };

  const saveNonce = tap.if(
    get("replay-nonce"),
    (headers) => {
      state.nonce = headers["replay-nonce"];
    },
  );

  const fetchFreshNonce = () =>
    pipe(
      directory,
      [
        get("newNonce"),
        fetchHead(fetch),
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

  const signedPost = ({ url, payload, accountKey, accountUrl, accept = "application/json", retries = 1 }) =>
    pipe(
      state,
      [
        getNonce,
        (nonce) => signJws({ payload, url, nonce, accountKey, accountUrl }),
        (jws) =>
          fetch(url, {
            method: "POST",
            headers: {
              "Content-Type": "application/jose+json",
              Accept: accept,
            },
            body: JSON.stringify(jws),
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
          () => signedPost({ url, payload, accountKey, accountUrl, accept, retries: retries - 1 }),
          pipe([acmeErrorOf, reject]),
        ]),
      ],
    );

  return { getNonce: () => getNonce(state), signedPost };
};
