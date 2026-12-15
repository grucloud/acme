import { mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import rubico from "rubico";
import callProp from "rubico/x/callProp.js";
import {
  createAcmeClient,
  generateAccountKey,
  generateDomainKey,
  LETS_ENCRYPT_STAGING,
} from "../index.js";

const { assign, filter, get, map, pipe, tap, tryCatch } = rubico;

const parseDomains = pipe([
  callProp("split", ","),
  map(callProp("trim")),
  filter(Boolean),
]);

// Replace these hooks with your DNS provider API (Cloudflare, Route53, etc.)
const createTxtRecord = ({ domain, dns01 }) => {
  console.log(`Create TXT record: _acme-challenge.${domain} -> ${dns01}`);
};

const deleteTxtRecord = ({ domain }) => {
  console.log(`Delete TXT record: _acme-challenge.${domain}`);
};

const issueDns01Cert = ({
  directoryUrl = process.env.ACME_DIRECTORY_URL ?? LETS_ENCRYPT_STAGING,
  domains = parseDomains(process.env.ACME_DOMAINS ?? "example.com,*.example.com"),
  email = process.env.ACME_EMAIL ?? "ops@example.com",
  outDir = process.env.ACME_OUT_DIR ?? "./certs",
} = {}) =>
  pipe(
    {
      outDir: resolve(outDir),
      accountKey: generateAccountKey(),
      domainKey: generateDomainKey({ type: "ec", namedCurve: "P-384" }),
    },
    [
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
        issued: ({ client, accountKey, account, domainKey }) =>
          client.obtainCertificate({
            accountKey,
            accountUrl: account.url,
            domains,
            domainKey,
            challengeType: "dns-01",
            onChallenge: createTxtRecord,
            onChallengeCleanup: deleteTxtRecord,
          }),
      }),
      tap(({ outDir: dir, domainKey, issued }) => {
        mkdirSync(dir, { recursive: true });
        writeFileSync(join(dir, "fullchain.pem"), issued.certificate, "utf8");
        writeFileSync(
          join(dir, "privkey.pem"),
          domainKey.privateKey.export({ type: "pkcs8", format: "pem" }),
          { mode: 0o600 },
        );
      }),
      tap(({ outDir: dir }) => console.log(`Wildcard certificate written to ${dir}/fullchain.pem`)),
      get("issued"),
    ],
  );

pipe(
  {},
  [
    tryCatch(issueDns01Cert, (error) => {
      console.error(error.message);
      process.exitCode = 1;
    }),
  ],
);
