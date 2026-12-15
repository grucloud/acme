import { mkdirSync, unlinkSync, writeFileSync } from "node:fs";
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

const writeChallengeFile = (challengeDir) => ({ token, keyAuthorization }) => {
  mkdirSync(challengeDir, { recursive: true });
  writeFileSync(join(challengeDir, token), keyAuthorization, "utf8");
};

const removeChallengeFile = (challengeDir) =>
  tryCatch(
    ({ token }) => unlinkSync(join(challengeDir, token)),
    () => undefined,
  );

const issueWebrootCert = ({
  directoryUrl = process.env.ACME_DIRECTORY_URL ?? LETS_ENCRYPT_STAGING,
  domains = parseDomains(process.env.ACME_DOMAINS ?? "example.com"),
  email = process.env.ACME_EMAIL ?? "ops@example.com",
  webroot = process.env.ACME_WEBROOT ?? "./webroot",
  outDir = process.env.ACME_OUT_DIR ?? "./certs",
} = {}) =>
  pipe(
    {
      challengeDir: resolve(webroot, ".well-known", "acme-challenge"),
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
        issued: ({ client, accountKey, account, domainKey, challengeDir }) =>
          client.obtainCertificate({
            accountKey,
            accountUrl: account.url,
            domains,
            domainKey,
            challengeType: "http-01",
            onChallenge: writeChallengeFile(challengeDir),
            onChallengeCleanup: removeChallengeFile(challengeDir),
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
      tap(({ outDir: dir }) => console.log(`Certificate written to ${dir}/fullchain.pem`)),
      get("issued"),
    ],
  );

pipe(
  {},
  [
    tryCatch(issueWebrootCert, (error) => {
      console.error(error.message);
      process.exitCode = 1;
    }),
  ],
);
