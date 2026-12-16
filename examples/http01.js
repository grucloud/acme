import assert from "node:assert/strict";
import { mkdir, unlink, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import rubico from "rubico";
import callProp from "rubico/x/callProp.js";
import identity from "rubico/x/identity.js";
import isEmpty from "rubico/x/isEmpty.js";
import prepend from "rubico/x/prepend.js";
import {
  createAcmeClient,
  generateAccountKey,
  generateDomainKey,
  LETS_ENCRYPT_STAGING,
} from "../index.js";

const { all, and, assign, eq, filter, get, map, not, pipe, switchCase, tap, tryCatch } = rubico;

const joinIn = (name) => (dir) => join(dir, name);
const joinUnder = (dir) => (name) => join(dir, name);
const writeText = (content, options = "utf8") => (filePath) => writeFile(filePath, content, options);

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

const writeChallengeFile = (challengeDir) => ({ token, keyAuthorization }) =>
  pipe(
    challengeDir,
    [
      tap((dir) => mkdir(dir, { recursive: true })),
      joinIn(token),
      writeText(keyAuthorization),
    ],
  );

const removeChallengeFile = (challengeDir) =>
  tryCatch(
    pipe([get("token"), joinUnder(challengeDir), unlink]),
    () => undefined,
  );

const writeIssuedFiles = ({ outDir, domainKey, issued }) =>
  pipe(
    outDir,
    [
      tap((dir) => mkdir(dir, { recursive: true })),
      all([
        pipe([joinIn("fullchain.pem"), writeText(issued.certificate)]),
        (dir) =>
          pipe(domainKey, [
            get("privateKey"),
            callProp("export", { type: "pkcs8", format: "pem" }),
            (pem) => pipe(dir, [joinIn("privkey.pem"), writeText(pem, { mode: 0o600 })]),
          ]),
      ]),
    ],
  );

export const issueWebrootCert = ({
  domains,
  contact,
  directoryUrl = LETS_ENCRYPT_STAGING,
  webroot = "./webroot",
  outDir = "./certs",
}) =>
  pipe(
    { domains, contact, webroot, outDir },
    [
      assign({
        domains: pipe([get("domains"), requireList("domains")]),
        contact: pipe([get("contact"), requireList("contact"), map(toContactUri)]),
        challengeDir: ({ webroot: root }) => resolve(root, ".well-known", "acme-challenge"),
        outDir: ({ outDir: dir }) => resolve(dir),
        accountKey: generateAccountKey,
        domainKey: () => generateDomainKey({ type: "ec", namedCurve: "P-384" }),
        client: () => createAcmeClient({ directoryUrl }),
      }),
      assign({
        account: ({ client, accountKey, contact: contactUris }) =>
          client.createAccount({
            accountKey,
            contact: contactUris,
            termsOfServiceAgreed: true,
          }),
      }),
      assign({
        issued: ({ client, accountKey, account, domainKey, challengeDir, domains: domainList }) =>
          client.obtainCertificate({
            accountKey,
            accountUrl: account.url,
            domains: domainList,
            domainKey,
            challengeType: "http-01",
            onChallenge: writeChallengeFile(challengeDir),
            onChallengeCleanup: removeChallengeFile(challengeDir),
          }),
      }),
      tap(writeIssuedFiles),
      tap(({ outDir: dir }) => console.log(`Certificate written to ${dir}/fullchain.pem`)),
      get("issued"),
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
              directoryUrl: get("ACME_DIRECTORY_URL", LETS_ENCRYPT_STAGING),
              webroot: get("ACME_WEBROOT", "./webroot"),
              outDir: get("ACME_OUT_DIR", "./certs"),
            }),
            tryCatch(
              issueWebrootCert,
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
