import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  all,
  callProp,
  eq,
  identity,
  pipe,
  prepend,
  switchCase,
  tap,
} from "riocuru";
import { end, writeHead } from "../http.js";

export const joinIn = (name) => (dir) => join(dir, name);

export const makeTempDir = (context) => (prefix) =>
  pipe(
    tmpdir,
    joinIn(prefix),
    mkdtemp,
    tap((dir) => context.after(() => rm(dir, { recursive: true, force: true })))
  )();

export const closeHttpServer = (server) => () =>
  new Promise((resolveClose) =>
    pipe(
      server,
      tap((s) => s.closeAllConnections?.()),
      callProp("close", resolveClose)
    )
  );

export const createNextNonce =
  (prefix) =>
  ({ state }) =>
  () =>
    pipe(
      state,
      (s) => (s.nonceSeq += 1),
      String,
      prepend(prefix),
      tap((n) => state.activeNonces.add(n))
    );

export const orderPathFromFinalize = callProp("slice", 0, -"/finalize".length);

const encodeJson = switchCase(eq(identity, null), "", JSON.stringify);

export const createSendJson =
  ({ nextNonce }) =>
  (res) =>
  ({ status, body, headers = {} }) =>
    pipe(
      nextNonce,
      (nonce) => ({
        "Content-Type": "application/json",
        "Replay-Nonce": nonce,
        ...headers,
      }),
      writeHead(res, status),
      () => body,
      encodeJson,
      end(res)
    )();

export const sendDirectory = ({ res, baseUrl, overrides }) =>
  pipe(
    baseUrl,
    (base) => ({
      newNonce: `${base}/new-nonce`,
      newAccount: `${base}/new-account`,
      newOrder: `${base}/new-order`,
      revokeCert: `${base}/revoke-cert`,
      ...overrides,
    }),
    JSON.stringify,
    tap(() => res.writeHead(200, { "Content-Type": "application/json" })),
    end(res)
  );

export const sendNonce = ({ res, nextNonce, override }) =>
  pipe(
    () => override ?? nextNonce(),
    all({ "Replay-Nonce": identity, "Cache-Control": "no-store" }),
    writeHead(res, 200),
    () => "",
    end(res)
  )();

export const sendWithNonce = ({ res, nextNonce, status, contentType, body }) =>
  pipe(
    nextNonce,
    all({ "Replay-Nonce": identity, "Content-Type": () => contentType }),
    writeHead(res, status),
    () => body,
    end(res)
  )();

export const sendCertificate = ({
  res,
  nextNonce,
  certificates,
  url,
  contentType,
}) =>
  pipe(
    certificates,
    callProp("get", url),
    (body) => ({
      res,
      nextNonce,
      status: 200,
      body,
      contentType: contentType ?? "application/pem-certificate-chain",
    }),
    sendWithNonce
  );
