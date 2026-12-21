import { once } from "node:events";
import { createServer as createHttpServer } from "node:http";
import { join } from "node:path";
import {
  all,
  and,
  assign,
  callProp,
  get,
  identity,
  isEmpty,
  map,
  not,
  objOf,
  pipe,
  prepend,
  switchCase,
  tap,
  tryCatch,
  unless,
} from "riocuru";
import { createAcmeClient, LETS_ENCRYPT_STAGING } from "./client.js";
import { end, writeHead } from "./http.js";
import { generateAccountKey, generateDomainKey } from "./crypto.js";
import {
  ensureStateDir,
  exportPrivatePem,
  isCertFresh,
  loadOrCreateAccount,
  loadOrCreateKey,
  loadOrRenewCertificate,
  readCert,
} from "./store.js";

const CHALLENGE_PREFIX = "/.well-known/acme-challenge/";
const DAY_MS = 24 * 60 * 60 * 1000;

const reject = (error) => Promise.reject(error);
const joinIn = (name) => (dir) => join(dir, name);
const waitFor = (event) => (emitter) => once(emitter, event);
const getChallenge = (challenges) => (token) => challenges.get(token);

const toContactUri = unless(callProp("includes", ":"), prepend("mailto:"));

const validateList = (name) =>
  switchCase(and(Array.isArray, not(isEmpty)), identity, () =>
    reject(new Error(`${name} is required.`))
  );

const closeHttpServer = switchCase(
  Boolean,
  (server) =>
    new Promise((resolveClose) =>
      pipe(
        server,
        tap(callProp("closeAllConnections")),
        tap(callProp("close", resolveClose))
      )
    ),
  undefined
);

const createChallengeServer = (challenges) =>
  createHttpServer((req, res) =>
    pipe(
      req,
      get("url"),
      switchCase(
        callProp("startsWith", CHALLENGE_PREFIX),
        pipe(
          callProp("slice", CHALLENGE_PREFIX.length),
          getChallenge(challenges),
          switchCase(
            Boolean,
            pipe(
              tap(() => res.writeHead(200, { "Content-Type": "text/plain" })),
              end(res)
            ),
            () =>
              pipe(
                res,
                tap(
                  callProp("writeHead", 404, { "Content-Type": "text/plain" })
                ),
                tap(callProp("end", "Not found"))
              )
          )
        ),
        pipe(
          prepend(`https://${req.headers.host}`),
          objOf("Location"),
          writeHead(res, 301),
          callProp("end")
        )
      )
    )
  );

// Starts an HTTP server answering /.well-known/acme-challenge/<token> and redirecting other traffic to HTTPS
export const startChallengeHttpServer = ({ port = 80 } = {}) =>
  pipe(
    createChallengeServer,
    tap(callProp("listen", port)),
    tap(waitFor("listening"))
  );

const checkAndRenewFor =
  ({ certPath, renew, key, renewBeforeDays }) =>
  (onRenew = identity) =>
    pipe(
      { certPath, renew },
      switchCase(
        pipe(get("certPath"), readCert, isCertFresh(renewBeforeDays)),
        false,
        pipe(
          loadOrRenewCertificate({ renewBeforeDays }),
          tap(pipe(all({ key, cert: identity }), onRenew)),
          () => true
        )
      )
    );

const buildManagedHandle = ({
  certPath,
  domainKey,
  certificate,
  httpServer,
  renew,
  renewBeforeDays,
  checkIntervalMs,
  onError,
}) =>
  pipe(
    domainKey,
    all({
      key: exportPrivatePem,
      state: () => ({ timer: undefined }),
    }),
    assign({
      checkAndRenew: pipe(
        ({ key }) => ({ certPath, renew, key, renewBeforeDays }),
        checkAndRenewFor
      ),
    }),
    all({
      key: get("key"),
      cert: () => certificate,
      httpServer: () => httpServer,
      checkAndRenew: get("checkAndRenew"),
      startRenewal:
        ({ state, checkAndRenew }) =>
        (onRenew) =>
          pipe(
            tap(() => clearInterval(state.timer)),
            () =>
              setInterval(
                () =>
                  pipe(
                    { onRenew },
                    tryCatch(pipe(get("onRenew"), checkAndRenew), onError)
                  ),
                checkIntervalMs
              ),
            tap(callProp("unref")),
            tap((timer) => (state.timer = timer))
          )(),
      stop:
        ({ state }) =>
        () =>
          pipe(
            state,
            tap(pipe(get("timer"), clearInterval)),
            tap((s) => (s.timer = undefined)),
            () => closeHttpServer(httpServer)
          ),
    })
  );

// Provisions, persists, and schedules renewal for an ACME certificate
export const manageCertificate = ({
  domains,
  contact,
  stateDir,
  directoryUrl = LETS_ENCRYPT_STAGING,
  fetch = globalThis.fetch,
  pollIntervalMs = 1000,
  maxPollAttempts = 30,
  timeoutMs = 30000,
  maxRetryDelayMs = 60000,
  maxResponseBytes = 1048576,
  allowInsecureHttp = false,
  challengeType = "http-01",
  httpPort = 80,
  renewBeforeDays = 30,
  checkIntervalMs = DAY_MS,
  onChallenge,
  onChallengeCleanup,
  onError = (err) => console.error("ACME renewal failed:", err.message),
}) =>
  pipe(
    { domains, contact },
    assign({
      challenges: () => new Map(),
      domains: pipe(get("domains"), validateList("domains")),
      contact: pipe(get("contact"), validateList("contact"), map(toContactUri)),
      stateDir: () => ensureStateDir(stateDir),
    }),
    assign({
      accountKey: pipe(
        get("stateDir"),
        joinIn("account.key.pem"),
        loadOrCreateKey(generateAccountKey)
      ),
      domainKey: pipe(
        get("stateDir"),
        joinIn("privkey.pem"),
        loadOrCreateKey(() =>
          generateDomainKey({ type: "ec", namedCurve: "P-384" })
        )
      ),
      accountPath: pipe(get("stateDir"), joinIn("account.json")),
      certPath: pipe(get("stateDir"), joinIn("fullchain.pem")),
    }),
    assign({
      httpServer: switchCase(
        () => Boolean(onChallenge),
        null,
        pipe(get("challenges"), startChallengeHttpServer({ port: httpPort }))
      ),
    }),
    assign({
      client: pipe(
        () => ({
          directoryUrl,
          fetch,
          pollIntervalMs,
          maxPollAttempts,
          timeoutMs,
          maxRetryDelayMs,
          maxResponseBytes,
          allowInsecureHttp,
        }),
        createAcmeClient
      ),
    }),
    assign({
      account: ({ accountPath, client, accountKey, contact: contactUris }) =>
        pipe(
          accountPath,
          loadOrCreateAccount({ client, accountKey, contact: contactUris })
        ),
    }),
    assign({
      renew:
        ({
          client,
          accountKey,
          account,
          domainKey,
          challenges,
          domains: domainList,
        }) =>
        () =>
          client.obtainCertificate({
            accountKey,
            accountUrl: account.url,
            domains: domainList,
            domainKey,
            challengeType,
            onChallenge:
              onChallenge ??
              (({ token, keyAuthorization }) =>
                challenges.set(token, keyAuthorization)),
            onChallengeCleanup:
              onChallengeCleanup ?? (({ token }) => challenges.delete(token)),
          }),
    }),
    assign({
      certificate: loadOrRenewCertificate({ renewBeforeDays }),
    }),
    pipe(
      ({ certPath, domainKey, certificate, httpServer, renew }) => ({
        certPath,
        domainKey,
        certificate,
        httpServer,
        renew,
        renewBeforeDays,
        checkIntervalMs,
        onError,
      }),
      buildManagedHandle
    )
  );
