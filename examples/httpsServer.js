import { once } from "node:events";
import { createServer as createHttpsServer } from "node:https";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import rubico from "rubico";
import callProp from "rubico/x/callProp.js";
import identity from "rubico/x/identity.js";
import {
  LETS_ENCRYPT_STAGING,
  manageCertificate,
} from "../index.js";

const { all, and, assign, eq, filter, get, map, pipe, switchCase, tap, tryCatch } = rubico;

const joinIn = (name) => (dir) => join(dir, name);

const parseList = pipe([
  switchCase([Boolean, identity, () => ""]),
  callProp("split", ","),
  map(callProp("trim")),
  filter(Boolean),
]);

const handleRequest = (_req, res) =>
  pipe(res, [
    tap(callProp("writeHead", 200, { "Content-Type": "text/plain" })),
    tap(callProp("end", "Hello over ACME-managed TLS!\n")),
  ]);

const createAppHttpsServer = ({ key, cert, httpsPort }) =>
  pipe(
    { key, cert },
    [
      (options) => createHttpsServer(options, handleRequest),
      tap(callProp("listen", httpsPort)),
      tap((server) => once(server, "listening")),
    ],
  );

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
      domains,
      contact,
      stateDir,
      directoryUrl,
      httpPort,
      renewBeforeDays,
    },
    [
      manageCertificate,
      (managed) =>
        pipe(
          { managed },
          [
            assign({
              httpsServer: ({ managed: { key, cert } }) =>
                createAppHttpsServer({ key, cert, httpsPort }),
            }),
            tap(({ httpsServer, managed: { startRenewal } }) =>
              pipe(httpsServer, [
                tap((server) => startRenewal((ctx) => server.setSecureContext(ctx))),
                tap(() =>
                  console.log(
                    `HTTPS server listening on :${httpsPort} (HTTP-01 responder on :${httpPort})`,
                  ),
                ),
              ]),
            ),
          ],
        ),
    ],
  );

pipe(
  process.argv,
  [
    get(1),
    tap.if(
      and([Boolean, pipe([resolve, eq(identity, fileURLToPath(import.meta.url))])]),
      () =>
        pipe(
          process.env,
          [
            all({
              domains: pipe([get("ACME_DOMAINS", ""), parseList]),
              contact: pipe([get("ACME_CONTACT", ""), parseList]),
              stateDir: switchCase([
                get("ACME_STATE_DIR"),
                get("ACME_STATE_DIR"),
                get("STATE_DIRECTORY"),
                pipe([get("STATE_DIRECTORY"), joinIn("acme")]),
                () => "",
              ]),
              directoryUrl: get("ACME_DIRECTORY_URL", LETS_ENCRYPT_STAGING),
              httpPort: pipe([get("HTTP_PORT", 80), Number]),
              httpsPort: pipe([get("HTTPS_PORT", 443), Number]),
              renewBeforeDays: pipe([get("ACME_RENEW_BEFORE_DAYS", 30), Number]),
            }),
            tryCatch(
              startTlsServer,
              pipe([
                tap((error) => console.error(error.message)),
                () => (process.exitCode = 1),
              ]),
            ),
          ],
        ),
    ),
  ],
);
