import assert from "node:assert/strict";
import { createPrivateKey, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { createServer as createHttpServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import rubico from "rubico";
import callProp from "rubico/x/callProp.js";
import identity from "rubico/x/identity.js";
import isEmpty from "rubico/x/isEmpty.js";
import isString from "rubico/x/isString.js";
import prepend from "rubico/x/prepend.js";
import {
  createAcmeClient,
  generateAccountKey,
  generateDomainKey,
  LETS_ENCRYPT_STAGING,
} from "../index.js";

const { and, assign, eq, filter, get, gt, map, not, pick, pipe, switchCase, tap, tryCatch } = rubico;

const CHALLENGE_PREFIX = "/.well-known/acme-challenge/";
const DAY_MS = 24 * 60 * 60 * 1000;

const joinIn = (dir) => (name) => join(dir, name);
const readUtf8 = (filePath) => readFile(filePath, "utf8");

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

const requireString = (name) =>
  tap(
    switchCase([
      and([isString, not(isEmpty)]),
      identity,
      () => assert(false, new Error(`${name} is required.`)),
    ]),
  );

const writeAtomic = ({ path, mode }) => (content) =>
  pipe(
    `${path}.tmp`,
    [
      tap((tmpPath) => writeFile(tmpPath, content, { mode })),
      (tmpPath) => rename(tmpPath, path),
    ],
  );

const exportPrivatePem = callProp("export", { type: "pkcs8", format: "pem" });

const loadOrCreateKey = (generate) => (path) =>
  pipe(
    path,
    [
      tryCatch(
        pipe([readUtf8, createPrivateKey]),
        () =>
          pipe(
            generate(),
            [
              get("privateKey"),
              tap(pipe([exportPrivatePem, writeAtomic({ path, mode: 0o600 })])),
            ],
          ),
      ),
    ],
  );

const loadOrCreateAccount = ({ client, accountKey, contact }) => (accountPath) =>
  pipe(
    accountPath,
    [
      tryCatch(
        pipe([readUtf8, JSON.parse]),
        () =>
          pipe(
            { accountKey, contact, termsOfServiceAgreed: true },
            [
              client.createAccount,
              tap(pipe([pick(["url"]), JSON.stringify, writeAtomic({ path: accountPath, mode: 0o600 })])),
            ],
          ),
      ),
    ],
  );

const isCertFresh = (renewBeforeDays) =>
  tryCatch(
    pipe([
      (pem) => new X509Certificate(pem),
      get("validTo"),
      Date.parse,
      (validUntil) => validUntil - Date.now(),
      gt(identity, renewBeforeDays * DAY_MS),
    ]),
    () => false,
  );

const readExistingCert = tryCatch(readUtf8, () => "");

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
      stateDir: pipe(stateDir, [requireString("stateDir"), resolve]),
      challenges: new Map(),
    },
    [
      tap(({ stateDir: dir }) => mkdir(dir, { recursive: true, mode: 0o700 })),
      assign({
        accountKey: ({ stateDir: dir }) =>
          pipe("account.key.pem", [joinIn(dir), loadOrCreateKey(generateAccountKey)]),
        domainKey: ({ stateDir: dir }) =>
          pipe("privkey.pem", [
            joinIn(dir),
            loadOrCreateKey(() => generateDomainKey({ type: "ec", namedCurve: "P-384" })),
          ]),
        accountPath: ({ stateDir: dir }) => joinIn(dir)("account.json"),
        certPath: ({ stateDir: dir }) => joinIn(dir)("fullchain.pem"),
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
        renew: ({ client, accountKey, account, domainKey, challenges, domains: domainList, certPath }) => () =>
          pipe(
            {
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
            },
            [
              client.obtainCertificate,
              tap(pipe([get("certificate"), writeAtomic({ path: certPath, mode: 0o644 })])),
            ],
          ),
      }),
      assign({
        certificate: ({ certPath, renew }) =>
          pipe(
            certPath,
            [
              readExistingCert,
              switchCase([
                isCertFresh(renewBeforeDays),
                identity,
                pipe([() => renew(), get("certificate")]),
              ]),
            ],
          ),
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
            certPath,
            [
              tryCatch(
                pipe([
                  readExistingCert,
                  switchCase([
                    isCertFresh(renewBeforeDays),
                    identity,
                    pipe([
                      () => renew(),
                      tap(({ certificate }) => {
                        httpsServer.setSecureContext({
                          key: exportPrivatePem(domainKey),
                          cert: certificate,
                        });
                      }),
                    ]),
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
