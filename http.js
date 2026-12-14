import rubico from "rubico";
import callProp from "rubico/x/callProp.js";
import identity from "rubico/x/identity.js";
import isEmpty from "rubico/x/isEmpty.js";
import { signJws } from "./crypto.js";

const { and, assign, eq, get, gt, not, or, pipe, switchCase, tap, tryCatch } = rubico;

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

const acmeErrorOf = ({ status, body }) =>
  Object.assign(
    new Error(get("detail", `ACME request failed with status ${status}`)(body)),
    {
      status,
      type: get("type")(body),
      detail: get("detail")(body),
      subproblems: get("subproblems")(body),
    },
  );

const readResponse = (response) =>
  pipe(
    {
      ok: response.ok,
      status: response.status,
      headers: headersOf(response),
    },
    [
      assign({
        contentType: pipe([get("headers"), get("content-type", "")]),
        text: () => response.text(),
      }),
      assign({ body: parseBody }),
      ({ ok, status, headers, body }) => ({ ok, status, headers, body }),
    ],
  );

// Creates a stateful ACME HTTP transport backed by closures (no classes)
export const createTransport = ({ directoryUrl, fetch = globalThis.fetch }) => {
  const state = {
    nonce: "",
    directoryPromise: undefined,
  };

  const fetchDirectory = pipe([
    () => fetch(directoryUrl, { headers: { Accept: "application/json" } }),
    switchCase([
      get("ok"),
      callProp("json"),
      (response) => Promise.reject(new Error(`Failed to fetch ACME directory (${response.status})`)),
    ]),
  ]);

  const getDirectory = () =>
    pipe(state, [
      switchCase([
        get("directoryPromise"),
        get("directoryPromise"),
        pipe([
          () => {
            const pending = fetchDirectory();
            state.directoryPromise = pending;
            return pending;
          },
          tryCatch(identity, (error) => {
            state.directoryPromise = undefined;
            return Promise.reject(error);
          }),
        ]),
      ]),
    ]);

  const consumeCachedNonce = () => {
    const cached = state.nonce;
    state.nonce = "";
    return cached;
  };

  const saveNonce = tap.if(
    get("replay-nonce"),
    (headers) => {
      state.nonce = headers["replay-nonce"];
    },
  );

  const fetchFreshNonce = pipe([
    getDirectory,
    get("newNonce"),
    (url) => fetch(url, { method: "HEAD" }),
    switchCase([
      get("ok"),
      pipe([
        headersOf,
        get("replay-nonce", ""),
        switchCase([
          not(isEmpty),
          identity,
          () => Promise.reject(new Error("ACME server did not return a Replay-Nonce header.")),
        ]),
      ]),
      (response) => Promise.reject(new Error(`Failed to fetch ACME nonce (${response.status})`)),
    ]),
  ]);

  const getNonce = () =>
    pipe(consumeCachedNonce(), [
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
        assign({
          jws: ({ payload: data, url: targetUrl, nonce, accountKey: key, accountUrl: kid }) =>
            signJws({ payload: data, url: targetUrl, nonce, accountKey: key, accountUrl: kid }),
        }),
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
          pipe([get("result"), ({ status, headers, body }) => ({ status, headers, body })]),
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
          pipe([get("result"), acmeErrorOf, (error) => Promise.reject(error)]),
        ]),
      ],
    );

  return { getDirectory, getNonce, signedPost };
};
