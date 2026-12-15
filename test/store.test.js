import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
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

test("ensureStateDir validates input and creates state directory with 0o700 permissions", async (context) => {
  await assert.rejects(() => ensureStateDir(""), /stateDir is required/);
  await assert.rejects(() => ensureStateDir(null), /stateDir is required/);

  const base = mkdtempSync(join(tmpdir(), "acme-store-dir-"));
  context.after(() => rmSync(base, { recursive: true, force: true }));

  const target = join(base, "nested", "acme");
  const resolved = await ensureStateDir(target);
  assert.equal(resolved, target);
  assert.equal(statSync(target).mode & 0o777, 0o700);
});

test("writeAtomic writes content with requested mode and leaves no .tmp file", async (context) => {
  const dir = mkdtempSync(join(tmpdir(), "acme-store-atomic-"));
  context.after(() => rmSync(dir, { recursive: true, force: true }));

  const filePath = join(dir, "secret.txt");
  await writeAtomic({ path: filePath, mode: 0o600 })("atomic-value");
  assert.equal(await readFile(filePath, "utf8"), "atomic-value");
  assert.equal(statSync(filePath).mode & 0o777, 0o600);
  await assert.rejects(() => readFile(`${filePath}.tmp`, "utf8"));
});

test("loadOrCreateKey creates and reloads private keys for both KeyPair and bare KeyObject", async (context) => {
  const dir = mkdtempSync(join(tmpdir(), "acme-store-key-"));
  context.after(() => rmSync(dir, { recursive: true, force: true }));

  const pairPath = join(dir, "account.key.pem");
  let pairCalls = 0;
  const created = await loadOrCreateKey(() => {
    pairCalls += 1;
    return generateAccountKey();
  })(pairPath);
  assert.equal(pairCalls, 1);
  assert.equal(statSync(pairPath).mode & 0o777, 0o600);

  const reloaded = await loadOrCreateKey(() => {
    pairCalls += 1;
    return generateAccountKey();
  })(pairPath);
  assert.equal(pairCalls, 1);
  assert.equal(exportPrivatePem(reloaded), exportPrivatePem(created));

  // Also works when generate returns a bare KeyObject
  const barePath = join(dir, "bare.key.pem");
  const bare = await loadOrCreateKey(() => generateAccountKey().privateKey)(barePath);
  assert.equal(exportPrivatePem(bare), await readFile(barePath, "utf8"));
});

test("loadOrCreateAccount registers once, persists { url }, and reloads from disk", async (context) => {
  const dir = mkdtempSync(join(tmpdir(), "acme-store-acct-"));
  context.after(() => rmSync(dir, { recursive: true, force: true }));

  const accountPath = join(dir, "account.json");
  const accountKey = generateAccountKey();
  let calls = 0;
  const mockClient = {
    createAccount: async ({ contact, termsOfServiceAgreed }) => {
      calls += 1;
      assert.deepEqual(contact, []);
      assert.equal(termsOfServiceAgreed, true);
      return { url: "https://acme.example/acct/42", account: { status: "valid" } };
    },
  };

  const created = await loadOrCreateAccount({ client: mockClient, accountKey })(accountPath);
  assert.equal(calls, 1);
  assert.equal(created.url, "https://acme.example/acct/42");
  assert.equal(statSync(accountPath).mode & 0o777, 0o600);

  const reloaded = await loadOrCreateAccount({
    client: mockClient,
    accountKey,
    contact: ["mailto:ops@store.example"],
    termsOfServiceAgreed: true,
  })(accountPath);
  assert.equal(calls, 1);
  assert.deepEqual(reloaded, { url: "https://acme.example/acct/42" });
});

test("readCert, isCertFresh, and loadOrRenewCertificate manage certificate lifecycle", async (context) => {
  const dir = mkdtempSync(join(tmpdir(), "acme-store-cert-"));
  context.after(() => rmSync(dir, { recursive: true, force: true }));

  const certPath = join(dir, "fullchain.pem");
  assert.equal(await readCert(certPath), "");
  assert.equal(isCertFresh()(""), false);
  assert.equal(isCertFresh()("not-a-cert"), false);

  const freshPem = makeSelfSignedCertPem(90);
  assert.equal(isCertFresh()(freshPem), true);
  assert.equal(isCertFresh(30)(freshPem), true);
  assert.equal(isCertFresh(120)(freshPem), false);

  let renewCalls = 0;
  const issued = await loadOrRenewCertificate()({
    certPath,
    renew: async () => {
      renewCalls += 1;
      return { certificate: freshPem };
    },
  });
  assert.equal(renewCalls, 1);
  assert.equal(issued, freshPem);
  assert.equal(await readCert(certPath), freshPem);
  assert.equal(statSync(certPath).mode & 0o777, 0o644);

  // Subsequent load reuses fresh certificate without calling renew()
  const reused = await loadOrRenewCertificate({ renewBeforeDays: 30 })({
    certPath,
    renew: async () => {
      renewCalls += 1;
      return { certificate: "should-not-run" };
    },
  });
  assert.equal(renewCalls, 1);
  assert.equal(reused, freshPem);
});
