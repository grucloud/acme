import { once } from "node:events";
import { createServer as createHttpServer } from "node:http";
import { join } from "node:path";
import rubico from "rubico";
import callProp from "rubico/x/callProp.js";
import identity from "rubico/x/identity.js";
import isEmpty from "rubico/x/isEmpty.js";
import prepend from "rubico/x/prepend.js";
import { createAcmeClient, LETS_ENCRYPT_STAGING } from "./client.js";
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

const { and, assign, get, map, not, pipe, switchCase, tap, tryCatch } = rubico;

const CHALLENGE_PREFIX = "/.well-known/acme-challenge/";
const DAY_MS = 24 * 60 * 60 * 1000;

const reject = (error) => Promise.reject(error);
const joinIn = (name) => (dir) => join(dir, name);

const toContactUri = switchCase([
  callProp("includes", ":"),
  identity,
  prepend("mailto:"),
]);

const validateList = (name) =>
  switchCase([
    and([Array.isArray, not(isEmpty)]),
    identity,
    () => reject(new Error(`${name} is required.`)),
  ]);

const closeHttpServer = switchCase([
  Boolean,
  (server) =>
    new Promise((resolveClose) => {
      server.closeAllConnections();
      server.close(resolveClose);
    }),
  () => undefined,
]);

// Starts an HTTP server answering /.well-known/acme-challenge/<token> and redirecting other traffic to HTTPS
export const startChallengeHttpServer = ({ port = 80, challenges }) =>
  pipe(
    createHttpServer((req, res) =>
      pipe(req.url, [
        switchCase([
          callProp("startsWith", CHALLENGE_PREFIX),
          pipe([
            callProp("slice", CHALLENGE_PREFIX.length),
            (token) => challenges.get(token),
            (value) => {
              res.writeHead(value ? 200 : 404, { "Content-Type": "text/plain" });
              res.end(value ?? "Not found");
            },
          ]),
          (url) => {
            res.writeHead(301, { Location: `https://${req.headers.host}${url}` });
            res.end();
          },
        ]),
      ]),
    ),
    [
      tap((server) => server.listen(port)),
      (server) => pipe(once(server, "listening"), [() => server]),
    ],
  );

const buildManagedHandle = ({ certPath, domainKey, certificate, httpServer, renew, renewBeforeDays, checkIntervalMs, onError }) => {
  const key = exportPrivatePem(domainKey);
  const state = { timer: undefined };

  const checkAndRenew = (onRenew = identity) =>
    pipe(
      { certPath, renew },
      [
        switchCase([
          pipe([get("certPath"), readCert, isCertFresh(renewBeforeDays)]),
          () => false,
          pipe([
            loadOrRenewCertificate({ renewBeforeDays }),
            tap((nextCert) => onRenew({ key, cert: nextCert })),
            () => true,
          ]),
        ]),
      ],
    );

  const startRenewal = (onRenew) => {
    clearInterval(state.timer);
    state.timer = setInterval(() => {
      pipe(
        { onRenew },
        [tryCatch(({ onRenew: notify }) => checkAndRenew(notify), onError)],
      );
    }, checkIntervalMs);
    state.timer.unref();
    return state.timer;
  };

  const stop = () => {
    clearInterval(state.timer);
    state.timer = undefined;
    return closeHttpServer(httpServer);
  };

  return {
    key,
    cert: certificate,
    httpServer,
    checkAndRenew,
    startRenewal,
    stop,
  };
};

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
    Promise.resolve({ domains, contact, challenges: new Map() }),
    [
      assign({
        domains: pipe([get("domains"), validateList("domains")]),
        contact: pipe([get("contact"), validateList("contact"), map(toContactUri)]),
        stateDir: () => ensureStateDir(stateDir),
      }),
      assign({
        accountKey: pipe([get("stateDir"), joinIn("account.key.pem"), loadOrCreateKey(generateAccountKey)]),
        domainKey: pipe([
          get("stateDir"),
          joinIn("privkey.pem"),
          loadOrCreateKey(() => generateDomainKey({ type: "ec", namedCurve: "P-384" })),
        ]),
        accountPath: pipe([get("stateDir"), joinIn("account.json")]),
        certPath: pipe([get("stateDir"), joinIn("fullchain.pem")]),
      }),
      assign({
        httpServer: switchCase([
          () => Boolean(onChallenge),
          () => null,
          ({ challenges }) => startChallengeHttpServer({ port: httpPort, challenges }),
        ]),
      }),
      assign({
        client: () =>
          createAcmeClient({
            directoryUrl,
            fetch,
            pollIntervalMs,
            maxPollAttempts,
            timeoutMs,
            maxRetryDelayMs,
            maxResponseBytes,
            allowInsecureHttp,
          }),
      }),
      assign({
        account: ({ accountPath, client, accountKey, contact: contactUris }) =>
          pipe(accountPath, [loadOrCreateAccount({ client, accountKey, contact: contactUris })]),
      }),
      assign({
        renew: ({ client, accountKey, account, domainKey, challenges, domains: domainList }) => () =>
          client.obtainCertificate({
            accountKey,
            accountUrl: account.url,
            domains: domainList,
            domainKey,
            challengeType,
            onChallenge:
              onChallenge ??
              (({ token, keyAuthorization }) => {
                challenges.set(token, keyAuthorization);
              }),
            onChallengeCleanup:
              onChallengeCleanup ??
              (({ token }) => {
                challenges.delete(token);
              }),
          }),
      }),
      assign({
        certificate: loadOrRenewCertificate({ renewBeforeDays }),
      }),
      ({ certPath, domainKey, certificate, httpServer, renew }) =>
        buildManagedHandle({
          certPath,
          domainKey,
          certificate,
          httpServer,
          renew,
          renewBeforeDays,
          checkIntervalMs,
          onError,
        }),
    ],
  );
