import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer as createHttpServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import rubico from "rubico";
import callProp from "rubico/x/callProp.js";
import identity from "rubico/x/identity.js";
import isEmpty from "rubico/x/isEmpty.js";
import prepend from "rubico/x/prepend.js";
import {
  createAcmeClient,
  ensureStateDir,
  exportPrivatePem,
  generateAccountKey,
  generateDomainKey,
  isCertFresh,
  LETS_ENCRYPT_STAGING,
  loadOrCreateAccount,
  loadOrCreateKey,
  loadOrRenewCertificate,
  readCert,
} from "../index.js";

const { and, assign, eq, filter, get, map, not, pipe, switchCase, tap, tryCatch } = rubico;

const CHALLENGE_PREFIX = "/.well-known/acme-challenge/";
const DAY_MS = 24 * 60 * 60 * 1000;

const joinIn = (name) => (dir) => join(dir, name);

const parseList = pipe([
  switchCase([Boolean, identity, () => ""]),
  callProp("split", ","),
  map(callProp("trim")),
  filter(Boolean),
]);

const toContactUri = switchCase([
  callProp("includes", ":"),
  identity,
  prepend("mailto:"),
]);

const requireList = (name) =>
  tap(
    switchCase([
      not(isEmpty),
      identity,
      () => assert(false, new Error(`${name} is required.`)),
    ]),
  );

const startChallengeHttpServer = ({ port, challenges }) => {
  const server = createHttpServer((req, res) =>
    pipe(req.url ?? "", [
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
  );

  server.listen(port);
  return pipe(once(server, "listening"), [() => server]);
};

export const startTlsServer = ({
  domains,
  contact,
  stateDir,
  directoryUrl = LETS_ENCRYPT_STAGING,
  httpPort = 80,
  httpsPort = 443,
  renewBeforeDays = 30,
}) =>
  pipe(
    {
      domains: pipe(domains, [requireList("domains")]),
      contact: pipe(contact, [requireList("contact"), map(toContactUri)]),
      challenges: new Map(),
    },
    [
      assign({ stateDir: () => ensureStateDir(stateDir) }),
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
        httpServer: ({ challenges }) => startChallengeHttpServer({ port: httpPort, challenges }),
      }),
      assign({ client: () => createAcmeClient({ directoryUrl }) }),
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
            challengeType: "http-01",
            onChallenge: ({ token, keyAuthorization }) => {
              challenges.set(token, keyAuthorization);
            },
            onChallengeCleanup: ({ token }) => {
              challenges.delete(token);
            },
          }),
      }),
      assign({
        certificate: loadOrRenewCertificate({ renewBeforeDays }),
      }),
      assign({
        httpsServer: ({ domainKey, certificate }) => {
          const server = createHttpsServer(
            {
              key: exportPrivatePem(domainKey),
              cert: certificate,
            },
            (_req, res) => {
              res.writeHead(200, { "Content-Type": "text/plain" });
              res.end("Hello over ACME-managed TLS!\n");
            },
          );
          server.listen(httpsPort);
          return pipe(once(server, "listening"), [() => server]);
        },
      }),
      tap(({ httpsServer, domainKey, certPath, renew }) => {
        // Check daily and renew + hot-reload TLS context when within renewBeforeDays of expiry
        const timer = setInterval(() => {
          pipe(
            { certPath, renew },
            [
              tryCatch(
                switchCase([
                  pipe([get("certPath"), readCert, isCertFresh(renewBeforeDays)]),
                  identity,
                  pipe([
                    loadOrRenewCertificate({ renewBeforeDays }),
                    tap((certificate) => {
                      httpsServer.setSecureContext({
                        key: exportPrivatePem(domainKey),
                        cert: certificate,
                      });
                    }),
                  ]),
                ]),
                (err) => console.error("ACME renewal failed:", err.message),
              ),
            ],
          );
        }, DAY_MS);
        timer.unref();
        console.log(`HTTPS server listening on :${httpsPort} (HTTP-01 responder on :${httpPort})`);
      }),
    ],
  );

pipe(
  process.argv[1],
  [
    tap.if(
      and([Boolean, pipe([resolve, eq(identity, fileURLToPath(import.meta.url))])]),
      () =>
        pipe(
          {
            domains: parseList(process.env.ACME_DOMAINS),
            contact: parseList(process.env.ACME_CONTACT),
            stateDir:
              process.env.ACME_STATE_DIR ??
              (process.env.STATE_DIRECTORY ? join(process.env.STATE_DIRECTORY, "acme") : ""),
            directoryUrl: process.env.ACME_DIRECTORY_URL ?? LETS_ENCRYPT_STAGING,
            httpPort: Number(process.env.HTTP_PORT ?? 80),
            httpsPort: Number(process.env.HTTPS_PORT ?? 443),
            renewBeforeDays: Number(process.env.ACME_RENEW_BEFORE_DAYS ?? 30),
          },
          [
            tryCatch(startTlsServer, (error) => {
              console.error(error.message);
              process.exitCode = 1;
            }),
          ],
        ),
    ),
  ],
);
