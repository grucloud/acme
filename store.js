import { createPrivateKey, X509Certificate } from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import rubico from "rubico";
import callProp from "rubico/x/callProp.js";
import identity from "rubico/x/identity.js";
import isEmpty from "rubico/x/isEmpty.js";
import isString from "rubico/x/isString.js";

const { and, get, gt, not, pick, pipe, switchCase, tap, tryCatch } = rubico;

const DAY_MS = 24 * 60 * 60 * 1000;

const reject = (error) => Promise.reject(error);
const readUtf8 = (filePath) => readFile(filePath, "utf8");

// Exports a KeyObject private key as a PKCS#8 PEM string
export const exportPrivatePem = callProp("export", { type: "pkcs8", format: "pem" });

// Writes a file atomically via a temporary sibling file and rename
export const writeAtomic = ({ path, mode }) => (content) =>
  pipe(
    `${path}.tmp`,
    [
      tap((tmpPath) => writeFile(tmpPath, content, { mode })),
      (tmpPath) => rename(tmpPath, path),
    ],
  );

// Validates and creates the persistent ACME state directory with 0o700 permissions
export const ensureStateDir = pipe([
  switchCase([
    and([isString, not(isEmpty)]),
    resolve,
    () => reject(new Error("stateDir is required.")),
  ]),
  tap((dir) => mkdir(dir, { recursive: true, mode: 0o700 })),
]);

// Loads an existing PKCS#8 private key from disk, or generates and persists a new one (0o600)
export const loadOrCreateKey = (generate) => (path) =>
  pipe(
    path,
    [
      tryCatch(
        pipe([readUtf8, createPrivateKey]),
        () =>
          pipe(
            generate(),
            [
              (generated) => generated?.privateKey ?? generated,
              tap(pipe([exportPrivatePem, writeAtomic({ path, mode: 0o600 })])),
            ],
          ),
      ),
    ],
  );

// Loads an existing ACME account descriptor ({ url }) from disk, or registers and persists a new account (0o600)
export const loadOrCreateAccount = ({
  client,
  accountKey,
  contact = [],
  termsOfServiceAgreed = true,
}) => (accountPath) =>
  pipe(
    accountPath,
    [
      tryCatch(
        pipe([readUtf8, JSON.parse]),
        () =>
          pipe(
            { accountKey, contact, termsOfServiceAgreed },
            [
              client.createAccount,
              tap(pipe([pick(["url"]), JSON.stringify, writeAtomic({ path: accountPath, mode: 0o600 })])),
            ],
          ),
      ),
    ],
  );

// Reads a PEM certificate from disk, returning "" when missing or unreadable
export const readCert = tryCatch(readUtf8, () => "");

// Returns true when a PEM certificate is valid for more than renewBeforeDays days
export const isCertFresh = (renewBeforeDays = 30) =>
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

// Reuses a fresh PEM certificate from disk, or invokes renew() and persists the renewed PEM atomically (0o644)
export const loadOrRenewCertificate = ({ renewBeforeDays = 30 } = {}) => ({ certPath, renew }) =>
  pipe(
    certPath,
    [
      readCert,
      switchCase([
        isCertFresh(renewBeforeDays),
        identity,
        pipe([
          () => renew(),
          get("certificate"),
          tap(writeAtomic({ path: certPath, mode: 0o644 })),
        ]),
      ]),
    ],
  );
