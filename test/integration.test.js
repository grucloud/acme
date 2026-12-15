import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { test } from "node:test";
import {
  createAcmeClient,
  generateAccountKey,
  generateDomainKey,
} from "../index.js";

const DIRECTORY_URL = process.env.ACME_INTEGRATION_DIRECTORY_URL;
const DOMAIN = process.env.ACME_INTEGRATION_DOMAIN ?? "localhost.localdomain";
const HTTP_PORT = Number(process.env.ACME_INTEGRATION_HTTP_PORT ?? 5002);
const CHALLENGE_PREFIX = "/.well-known/acme-challenge/";

test(
  "integration: issues and revokes a certificate via HTTP-01 against a live ACME server (e.g. Pebble)",
  { skip: !DIRECTORY_URL },
  async (context) => {
    const challenges = new Map();
    const challengeServer = createServer((req, res) => {
      if (req.url?.startsWith(CHALLENGE_PREFIX)) {
        const token = req.url.slice(CHALLENGE_PREFIX.length);
        const keyAuth = challenges.get(token);
        if (keyAuth) {
          res.writeHead(200, { "Content-Type": "text/plain" });
          res.end(keyAuth);
          return;
        }
      }
      res.writeHead(404);
      res.end("Not found");
    });

    challengeServer.listen(HTTP_PORT, "0.0.0.0");
    await once(challengeServer, "listening");
    context.after(() => new Promise((resolve) => {
      challengeServer.closeAllConnections?.();
      challengeServer.close(resolve);
    }));

    const client = await createAcmeClient({
      directoryUrl: DIRECTORY_URL,
      pollIntervalMs: 500,
    });
    const accountKey = generateAccountKey();
    const { url: accountUrl, account } = await client.createAccount({
      accountKey,
      contact: ["mailto:integration@example.com"],
      termsOfServiceAgreed: true,
    });
    assert.equal(account.status, "valid");

    const domainKey = generateDomainKey({ type: "ec", namedCurve: "P-384" });
    const issued = await client.obtainCertificate({
      accountKey,
      accountUrl,
      domains: [DOMAIN],
      domainKey,
      challengeType: "http-01",
      onChallenge: ({ token, keyAuthorization }) => {
        challenges.set(token, keyAuthorization);
      },
      onChallengeCleanup: ({ token }) => {
        challenges.delete(token);
      },
    });

    assert.equal(issued.order.status, "valid");
    assert.match(issued.certificate, /^-----BEGIN CERTIFICATE-----/);

    const revoked = await client.revokeCertificate({
      accountKey,
      accountUrl,
      certificatePem: issued.certificate,
      reason: 4,
    });
    assert.equal(revoked.status, 200);
  },
);
