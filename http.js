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

  const getNonce = () =>
    pipe(state, [
      consumeCachedNonce,
      switchCase([
        not(isEmpty),
        identity,
        fetchFreshNonce,
      ]),
    ]);

  const signedPost = ({ url, payload, accountKey, accountUrl, accept = "application/json", retries = 1 }) =>
    pipe(
      { url, payload, accountKey, accountUrl, accept, retries },
      [
        assign({ nonce: getNonce }),
        assign({ jws: signJws }),
        assign({
          response: ({ url: targetUrl, accept: acceptHeader, jws }) =>
            fetch(targetUrl, {
              method: "POST",
              headers: {
                "Content-Type": "application/jose+json",
                Accept: acceptHeader,
              },
              body: JSON.stringify(jws),
            }),
        }),
        assign({ result: pipe([get("response"), readResponse]) }),
        tap(pipe([get("result.headers"), saveNonce])),
        switchCase([
          get("result.ok"),
          pipe([get("result"), pick(["status", "headers", "body"])]),
          and([
            eq(get("result.body.type"), BAD_NONCE_TYPE),
            gt(get("retries"), 0),
          ]),
          ({ url: targetUrl, payload: data, accountKey: key, accountUrl: kid, accept: acceptHeader, retries: left }) =>
            signedPost({
              url: targetUrl,
              payload: data,
              accountKey: key,
              accountUrl: kid,
              accept: acceptHeader,
              retries: left - 1,
            }),
          pipe([get("result"), acmeErrorOf, reject]),
        ]),
      ],
    );

  return { getNonce, signedPost };
};
