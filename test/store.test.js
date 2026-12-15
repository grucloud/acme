import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFile, stat } from "node:fs/promises";
import { test } from "node:test";
import rubico from "rubico";
import append from "rubico/x/append.js";
import identity from "rubico/x/identity.js";
import {
  ensureStateDir,
  exportPrivatePem,
  generateAccountKey,
  isCertFresh,
  loadOrCreateAccount,
  loadOrCreateKey,
  loadOrRenewCertificate,
  readCert,
  writeAtomic,
} from "../index.js";
import { joinIn, makeTempDir } from "./helpers.js";

const { all, assign, get, pipe, tap } = rubico;

const makeSelfSignedCertPem = (days) =>
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:P-384",
      "-nodes",
      "-keyout",
      "/dev/null",
      "-days",
      String(days),
      "-subj",
      "/CN=store.example",
    ],
    { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] },
  );

test("ensureStateDir validates input and creates state directory with 0o700 permissions", (context) =>
  pipe(
    [
      () => assert.rejects(() => ensureStateDir(""), /stateDir is required/),
      () => assert.rejects(() => ensureStateDir(null), /stateDir is required/),
    ],
    [
      all,
      () => pipe("acme-store-dir-", [makeTempDir(context)]),
      joinIn("nested"),
      joinIn("acme"),
      (target) =>
        pipe(target, [
          ensureStateDir,
          tap((resolved) => assert.equal(resolved, target)),
          stat,
          tap((info) => assert.equal(info.mode & 0o777, 0o700)),
        ]),
    ],
  ),
);

test("writeAtomic writes content with requested mode and leaves no .tmp file", (context) =>
  pipe("acme-store-atomic-", [
    makeTempDir(context),
    joinIn("secret.txt"),
    tap((filePath) => pipe("atomic-value", [writeAtomic({ path: filePath, mode: 0o600 })])),
    tap((filePath) =>
      pipe(filePath, [
        (p) => readFile(p, "utf8"),
        (content) => assert.equal(content, "atomic-value"),
      ]),
    ),
    tap((filePath) =>
      pipe(filePath, [stat, (info) => assert.equal(info.mode & 0o777, 0o600)]),
    ),
    pipe([append(".tmp"), (tmpPath) => assert.rejects(() => readFile(tmpPath, "utf8"))]),
  ]),
);

test("loadOrCreateKey creates and reloads private keys for both KeyPair and bare KeyObject", (context) =>
  pipe("acme-store-key-", [
    makeTempDir(context),
    all({
      dir: identity,
      counters: () => ({ pairCalls: 0 }),
      pairPath: joinIn("account.key.pem"),
      barePath: joinIn("bare.key.pem"),
    }),
    assign({
      created: ({ pairPath, counters }) =>
        pipe(pairPath, [
          loadOrCreateKey(() => {
            counters.pairCalls += 1;
            return generateAccountKey();
          }),
        ]),
    }),
    tap(({ counters, pairPath }) =>
      pipe(pairPath, [
        tap(() => assert.equal(counters.pairCalls, 1)),
        stat,
        tap((info) => assert.equal(info.mode & 0o777, 0o600)),
      ]),
    ),
    assign({
      reloaded: ({ pairPath, counters }) =>
        pipe(pairPath, [
          loadOrCreateKey(() => {
            counters.pairCalls += 1;
            return generateAccountKey();
          }),
        ]),
    }),
    tap(({ counters, created, reloaded }) => {
      assert.equal(counters.pairCalls, 1);
      assert.equal(exportPrivatePem(reloaded), exportPrivatePem(created));
    }),
    assign({
      bare: ({ barePath }) => pipe(barePath, [loadOrCreateKey(() => generateAccountKey().privateKey)]),
    }),
    tap(({ bare, barePath }) =>
      pipe(barePath, [
        (p) => readFile(p, "utf8"),
        (diskPem) => assert.equal(exportPrivatePem(bare), diskPem),
      ]),
    ),
  ]),
);

test("loadOrCreateAccount registers once, persists { url }, and reloads from disk", (context) =>
  pipe("acme-store-acct-", [
    makeTempDir(context),
    all({
      dir: identity,
      counters: () => ({ calls: 0 }),
      accountPath: joinIn("account.json"),
      accountKey: generateAccountKey,
    }),
    assign({
      mockClient: ({ counters }) => ({
        createAccount: ({ contact, termsOfServiceAgreed }) =>
          pipe(
            { contact, termsOfServiceAgreed },
            [
              tap(() => {
                counters.calls += 1;
              }),
              tap((args) => assert.deepEqual(args.contact, [])),
              tap((args) => assert.equal(args.termsOfServiceAgreed, true)),
              () => ({ url: "https://acme.example/acct/42", account: { status: "valid" } }),
            ],
          ),
      }),
    }),
    assign({
      created: ({ accountPath, mockClient, accountKey }) =>
        pipe(accountPath, [loadOrCreateAccount({ client: mockClient, accountKey })]),
    }),
    tap(({ counters, created, accountPath }) =>
      pipe(accountPath, [
        tap(() => assert.equal(counters.calls, 1)),
        tap(() => assert.equal(created.url, "https://acme.example/acct/42")),
        stat,
        tap((info) => assert.equal(info.mode & 0o777, 0o600)),
      ]),
    ),
    assign({
      reloaded: ({ accountPath, mockClient, accountKey }) =>
        pipe(accountPath, [
          loadOrCreateAccount({
            client: mockClient,
            accountKey,
            contact: ["mailto:ops@store.example"],
            termsOfServiceAgreed: true,
          }),
        ]),
    }),
    tap(({ counters, reloaded }) => {
      assert.equal(counters.calls, 1);
      assert.deepEqual(reloaded, { url: "https://acme.example/acct/42" });
    }),
  ]),
);

test("readCert, isCertFresh, and loadOrRenewCertificate manage certificate lifecycle", (context) =>
  pipe("acme-store-cert-", [
    makeTempDir(context),
    all({
      certPath: joinIn("fullchain.pem"),
      freshPem: () => makeSelfSignedCertPem(90),
      counters: () => ({ renewCalls: 0 }),
    }),
    tap(({ certPath, freshPem }) =>
      pipe(certPath, [
        readCert,
        tap((pem) => assert.equal(pem, "")),
        () => assert.equal(pipe("", [isCertFresh()]), false),
        () => assert.equal(pipe("not-a-cert", [isCertFresh()]), false),
        () => assert.equal(pipe(freshPem, [isCertFresh()]), true),
        () => assert.equal(pipe(freshPem, [isCertFresh(30)]), true),
        () => assert.equal(pipe(freshPem, [isCertFresh(120)]), false),
      ]),
    ),
    assign({
      issued: ({ certPath, freshPem, counters }) =>
        pipe(
          {
            certPath,
            renew: () =>
              pipe(freshPem, [
                tap(() => {
                  counters.renewCalls += 1;
                }),
                (certificate) => ({ certificate }),
              ]),
          },
          [loadOrRenewCertificate()],
        ),
    }),
    tap(({ counters, issued, freshPem, certPath }) =>
      pipe(certPath, [
        tap(() => assert.equal(counters.renewCalls, 1)),
        tap(() => assert.equal(issued, freshPem)),
        readCert,
        tap((onDisk) => assert.equal(onDisk, freshPem)),
        () => stat(certPath),
        tap((info) => assert.equal(info.mode & 0o777, 0o644)),
      ]),
    ),
    assign({
      reused: ({ certPath, counters }) =>
        pipe(
          {
            certPath,
            renew: () =>
              pipe("should-not-run", [
                tap(() => {
                  counters.renewCalls += 1;
                }),
                (certificate) => ({ certificate }),
              ]),
          },
          [loadOrRenewCertificate({ renewBeforeDays: 30 })],
        ),
    }),
    tap(({ counters, reused, freshPem }) => {
      assert.equal(counters.renewCalls, 1);
      assert.equal(reused, freshPem);
    }),
  ]),
);
