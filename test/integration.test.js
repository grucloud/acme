import assert from "node:assert/strict";
import { generateKeyPairSync, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { writeFile } from "node:fs/promises";
import { createServer as createHttpsServer } from "node:https";
import { test } from "node:test";
import { connect as connectTls } from "node:tls";
import rubico from "rubico";
import callProp from "rubico/x/callProp.js";
import prepend from "rubico/x/prepend.js";
import {
  createAcmeClient,
  createAcmeServer,
  exportPrivatePem,
  generateAccountKey,
  generateDomainKey,
  manageCertificate,
  startChallengeHttpServer,
} from "../index.js";
import { closeHttpServer, joinIn, makeTempDir } from "./helpers.js";

const { all, assign, get, pipe, tap } = rubico;

const verifyTlsHandshake = ({ port, servername, ca }) =>
  new Promise((resolveHandshake, rejectHandshake) => {
    const socket = connectTls({ host: "127.0.0.1", port, servername, ca }, () => {
      const authorized = socket.authorized;
      const peerCert = socket.getPeerCertificate();
      socket.end();
      resolveHandshake({ authorized, peerCert });
    });
    socket.once("error", rejectHandshake);
  });


const startAppHttpsServer = ({ key, cert }) =>
  pipe(
    { key, cert },
    [
      (options) =>
        createHttpsServer(options, (_req, res) =>
          pipe(res, [tap(callProp("writeHead", 200)), tap(callProp("end", "ok"))]),
        ),
      tap((server) => server.listen(0, "127.0.0.1")),
      tap((server) => once(server, "listening")),
    ],
  );

const challengeHandlersFor = (challenges) => ({
  onChallenge: ({ token, keyAuthorization }) => challenges.set(token, keyAuthorization),
  onChallengeCleanup: pipe([get("token"), (token) => challenges.delete(token)]),
});

test("integration: issues, serves TLS, verifies X.509 chain, and revokes (kid & jwk) without Docker", (context) =>
  pipe(
    new Map(),
    [
      (challenges) => ({ challenges }),
      assign({
        challengeServer: pipe([
          get("challenges"),
          startChallengeHttpServer({ port: 0 }),
          tap((server) => context.after(closeHttpServer(server))),
        ]),
      }),
      assign({
        acmeServer: ({ challengeServer }) =>
          pipe(
            { httpPort: challengeServer.address().port },
            [
              createAcmeServer,
              tap((server) => context.after(() => server.close())),
            ],
          ),
      }),
      assign({
        client: ({ acmeServer }) =>
          createAcmeClient({ directoryUrl: acmeServer.directoryUrl, pollIntervalMs: 5 }),
        accountKey: generateAccountKey,
        domainKey: () => generateDomainKey({ type: "ec", namedCurve: "P-384" }),
        es512Key: () => generateKeyPairSync("ec", { namedCurve: "P-521" }),
        rsaDomainKey: () => generateDomainKey({ type: "rsa", modulusLength: 3072 }),
      }),
      assign({
        acct: ({ client, accountKey }) =>
          client.createAccount({
            accountKey,
            contact: ["mailto:integration@example.com"],
            termsOfServiceAgreed: true,
          }),
        es512Acct: ({ client, es512Key }) =>
          client.createAccount({
            accountKey: es512Key,
            contact: ["mailto:es512@example.com"],
            termsOfServiceAgreed: true,
          }),
      }),
      tap(({ acct }) => assert.equal(acct.account.status, "valid")),
      assign({
        issued: ({ client, accountKey, acct, domainKey, challenges }) =>
          client.obtainCertificate({
            accountKey,
            accountUrl: acct.url,
            domains: ["localhost.localdomain", "api.localhost.localdomain"],
            domainKey,
            challengeType: "http-01",
            ...challengeHandlersFor(challenges),
          }),
      }),
      tap(({ issued, acmeServer }) =>
        pipe(
          issued,
          [
            tap((res) => assert.equal(res.order.status, "valid")),
            tap((res) => assert.match(res.certificate, /^-----BEGIN CERTIFICATE-----/)),
            get("certificate"),
            callProp("split", "-----END CERTIFICATE-----"),
            get(0),
            (head) => `${head}-----END CERTIFICATE-----\n`,
            (leafPem) => new X509Certificate(leafPem),
            tap((leafCert) =>
              pipe(
                new X509Certificate(acmeServer.caCertPem),
                [
                  tap((caCert) => assert.equal(caCert.ca, true)),
                  tap(() => assert.equal(leafCert.ca, false)),
                  tap((caCert) => assert.equal(leafCert.verify(caCert.publicKey), true)),
                  tap(() => assert.equal(leafCert.checkHost("localhost.localdomain"), "localhost.localdomain")),
                  tap(() => assert.equal(leafCert.checkHost("api.localhost.localdomain"), "api.localhost.localdomain")),
                ],
              ),
            ),
          ],
        ),
      ),
      assign({
        httpsServer: ({ domainKey, issued }) =>
          pipe(
            { key: exportPrivatePem(domainKey.privateKey), cert: issued.certificate },
            [
              startAppHttpsServer,
              tap((server) => context.after(closeHttpServer(server))),
            ],
          ),
      }),
      assign({
        tlsInfo: ({ httpsServer, acmeServer }) =>
          verifyTlsHandshake({
            port: httpsServer.address().port,
            servername: "api.localhost.localdomain",
            ca: acmeServer.caCertPem,
          }),
      }),
      tap(({ tlsInfo }) => {
        assert.equal(tlsInfo.authorized, true);
        assert.equal(tlsInfo.peerCert.subject.CN, "localhost.localdomain");
      }),
      assign({
        revokedKid: ({ client, accountKey, acct, issued }) =>
          client.revokeCertificate({
            accountKey,
            accountUrl: acct.url,
            certificatePem: issued.certificate,
            reason: 4,
          }),
      }),
      tap(({ revokedKid }) => assert.equal(revokedKid.status, 200)),
      assign({
        rsaIssued: ({ client, es512Key, es512Acct, rsaDomainKey, challenges }) =>
          client.obtainCertificate({
            accountKey: es512Key,
            accountUrl: es512Acct.url,
            domains: ["rsa.localhost.localdomain"],
            domainKey: rsaDomainKey,
            challengeType: "http-01",
            ...challengeHandlersFor(challenges),
          }),
      }),
      assign({
        revokedJwk: ({ client, rsaDomainKey, rsaIssued }) =>
          client.revokeCertificate({
            accountKey: rsaDomainKey,
            certificatePem: rsaIssued.certificate,
            reason: 1,
          }),
      }),
      tap(({ revokedJwk }) => assert.equal(revokedJwk.status, 200)),
    ],
  ),
);

test("integration: manageCertificate issues, persists, and renews against createAcmeServer", (context) =>
  pipe(
    new Map(),
    [
      (challenges) => ({ challenges }),
      assign({
        stateDir: () => pipe("acme-int-mgr-", [makeTempDir(context)]),
        shortStateDir: () => pipe("acme-int-short-", [makeTempDir(context)]),
        challengeServer: pipe([
          get("challenges"),
          startChallengeHttpServer({ port: 0 }),
          tap((server) => context.after(closeHttpServer(server))),
        ]),
      }),
      assign({
        acmeServer: ({ challengeServer }) =>
          pipe(
            { httpPort: challengeServer.address().port, certValidityDays: 60 },
            [createAcmeServer, tap((server) => context.after(() => server.close()))],
          ),
        shortAcme: ({ challengeServer }) =>
          pipe(
            { httpPort: challengeServer.address().port, certValidityDays: 10 },
            [createAcmeServer, tap((server) => context.after(() => server.close()))],
          ),
      }),
      assign({
        managed: ({ stateDir, acmeServer, challenges }) =>
          pipe(
            {
              domains: ["managed.localhost.localdomain"],
              contact: ["ops@localhost.localdomain"],
              stateDir,
              directoryUrl: acmeServer.directoryUrl,
              pollIntervalMs: 5,
              renewBeforeDays: 30,
              ...challengeHandlersFor(challenges),
            },
            [manageCertificate, tap((m) => context.after(() => m.stop()))],
          ),
        shortManaged: ({ shortStateDir, shortAcme, challenges }) =>
          pipe(
            {
              domains: ["short.localhost.localdomain"],
              contact: ["ops@localhost.localdomain"],
              stateDir: shortStateDir,
              directoryUrl: shortAcme.directoryUrl,
              pollIntervalMs: 5,
              renewBeforeDays: 30,
              ...challengeHandlersFor(challenges),
            },
            [manageCertificate, tap((m) => context.after(() => m.stop()))],
          ),
      }),
      tap(({ acmeServer, managed }) =>
        pipe(
          acmeServer.caCertPem,
          [
            (pem) => new X509Certificate(pem),
            (caCert) => assert.equal(new X509Certificate(managed.cert).verify(caCert.publicKey), true),
          ],
        ),
      ),
      tap(({ managed }) =>
        pipe(managed, [callProp("checkAndRenew"), (renewed) => assert.equal(renewed, false)]),
      ),
      tap(({ shortManaged }) =>
        pipe(
          [],
          [
            (events) =>
              pipe(
                shortManaged.checkAndRenew((next) => events.push(next)),
                [
                  tap((renewed) => assert.equal(renewed, true)),
                  tap(() => assert.equal(events.length, 1)),
                ],
              ),
          ],
        ),
      ),
      tap(({ stateDir }) =>
        pipe(stateDir, [joinIn("fullchain.pem"), (p) => writeFile(p, "", "utf8")]),
      ),
      tap(({ managed }) =>
        pipe(managed, [callProp("checkAndRenew"), (renewed) => assert.equal(renewed, true)]),
      ),
    ],
  ),
);
