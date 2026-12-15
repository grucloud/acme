import { once } from "node:events";
import { createServer as createHttpServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import rubico from "rubico";
import callProp from "rubico/x/callProp.js";
import {
  createAcmeClient,
  generateAccountKey,
  generateDomainKey,
  LETS_ENCRYPT_STAGING,
} from "../index.js";

const { assign, filter, map, pipe, switchCase, tap, tryCatch } = rubico;

const CHALLENGE_PREFIX = "/.well-known/acme-challenge/";

const parseDomains = pipe([
  callProp("split", ","),
  map(callProp("trim")),
  filter(Boolean),
]);

const startChallengeHttpServer = ({ port, challenges }) => {
  const server = createHttpServer((req, res) =>
    pipe(req.url ?? "", [
      switchCase([
        callProp("startsWith", CHALLENGE_PREFIX),
        (url) => {
          const token = url.slice(CHALLENGE_PREFIX.length);
          const value = challenges.get(token);
          res.writeHead(value ? 200 : 404, { "Content-Type": "text/plain" });
          res.end(value ?? "Not found");
        },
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

const startTlsServer = ({
  directoryUrl = process.env.ACME_DIRECTORY_URL ?? LETS_ENCRYPT_STAGING,
  domains = parseDomains(process.env.ACME_DOMAINS ?? "example.com"),
  email = process.env.ACME_EMAIL ?? "ops@example.com",
  httpPort = Number(process.env.HTTP_PORT ?? 80),
  httpsPort = Number(process.env.HTTPS_PORT ?? 443),
} = {}) =>
  pipe(
    {
      challenges: new Map(),
      accountKey: generateAccountKey(),
      domainKey: generateDomainKey({ type: "ec", namedCurve: "P-384" }),
    },
    [
      assign({
        httpServer: ({ challenges }) => startChallengeHttpServer({ port: httpPort, challenges }),
      }),
      assign({ client: () => createAcmeClient({ directoryUrl }) }),
      assign({
        account: ({ client, accountKey }) =>
          client.createAccount({
            accountKey,
            contact: [`mailto:${email}`],
            termsOfServiceAgreed: true,
          }),
      }),
      assign({
        renew: ({ client, accountKey, account, domainKey, challenges }) => () =>
          client.obtainCertificate({
            accountKey,
            accountUrl: account.url,
            domains,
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
      assign({ issued: ({ renew }) => renew() }),
      assign({
        httpsServer: ({ domainKey, issued }) => {
          const server = createHttpsServer(
            {
              key: domainKey.privateKey.export({ type: "pkcs8", format: "pem" }),
              cert: issued.certificate,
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
      tap(({ httpsServer, domainKey, renew }) => {
        // Hot-reload TLS context every 60 days without dropping active connections
        const SIXTY_DAYS_MS = 60 * 24 * 60 * 60 * 1000;
        const timer = setInterval(() => {
          pipe(
            {},
            [
              tryCatch(
                pipe([
                  () => renew(),
                  tap(({ certificate }) => {
                    httpsServer.setSecureContext({
                      key: domainKey.privateKey.export({ type: "pkcs8", format: "pem" }),
                      cert: certificate,
                    });
                  }),
                ]),
                (err) => console.error("ACME renewal failed:", err.message),
              ),
            ],
          );
        }, SIXTY_DAYS_MS);
        timer.unref();
        console.log(`HTTPS server listening on :${httpsPort} (HTTP-01 responder on :${httpPort})`);
      }),
    ],
  );

pipe(
  {},
  [
    tryCatch(startTlsServer, (error) => {
      console.error(error.message);
      process.exitCode = 1;
    }),
  ],
);
