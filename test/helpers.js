import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import rubico from "rubico";
import callProp from "rubico/x/callProp.js";
import identity from "rubico/x/identity.js";
import prepend from "rubico/x/prepend.js";

const { eq, pipe, switchCase, tap } = rubico;

export const joinIn = (name) => (dir) => join(dir, name);

export const makeTempDir = (context) => (prefix) =>
  pipe([
    tmpdir,
    joinIn(prefix),
    mkdtemp,
    tap((dir) => context.after(() => rm(dir, { recursive: true, force: true }))),
  ])();

export const closeHttpServer = (server) => () =>
  new Promise((resolveClose) => pipe(server, [tap((s) => s.closeAllConnections?.()), callProp("close", resolveClose)]));

export const createNextNonce =
  (prefix) =>
  ({ state }) =>
  () =>
    pipe(state, [(s) => (s.nonceSeq += 1), String, prepend(prefix), tap((n) => state.activeNonces.add(n))]);

export const orderPathFromFinalize = callProp("slice", 0, -"/finalize".length);

const writeHeaders = (res, status) => (headers) => pipe(res, [tap(callProp("writeHead", status, headers))]);

export const endResponse = (res) => (payload) => pipe(res, [tap(callProp("end", payload))]);

const encodeJson = switchCase([eq(identity, null), () => "", JSON.stringify]);

export const createSendJson =
  ({ nextNonce }) =>
  (res) =>
  ({ status, body, headers = {} }) =>
    pipe([
      nextNonce,
      (nonce) => ({ "Content-Type": "application/json", "Replay-Nonce": nonce, ...headers }),
      writeHeaders(res, status),
      () => body,
      encodeJson,
      endResponse(res),
    ])();

export const sendDirectory = ({ res, baseUrl, overrides }) =>
  pipe(baseUrl, [
    (base) => ({
      newNonce: `${base}/new-nonce`,
      newAccount: `${base}/new-account`,
      newOrder: `${base}/new-order`,
      revokeCert: `${base}/revoke-cert`,
      ...overrides,
    }),
    JSON.stringify,
    tap(() => pipe(res, [callProp("writeHead", 200, { "Content-Type": "application/json" })])),
    endResponse(res),
  ]);

export const sendNonce = ({ res, nextNonce, override }) =>
  pipe([
    () => override ?? nextNonce(),
    (nonce) => ({ "Replay-Nonce": nonce, "Cache-Control": "no-store" }),
    writeHeaders(res, 200),
    () => "",
    endResponse(res),
  ])();

export const sendWithNonce = ({ res, nextNonce, status, contentType, body }) =>
  pipe([
    nextNonce,
    (nonce) => ({ "Replay-Nonce": nonce, "Content-Type": contentType }),
    writeHeaders(res, status),
    () => body,
    endResponse(res),
  ])();

export const sendCertificate = ({ res, nextNonce, certificates, url, contentType }) =>
  pipe(certificates, [
    callProp("get", url),
    (body) =>
      sendWithNonce({
        res,
        nextNonce,
        status: 200,
        body,
        contentType: contentType ?? "application/pem-certificate-chain",
      }),
  ]);
