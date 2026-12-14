import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { generateCoverageHtml } from "../scripts/coverageHtml.js";

test("generateCoverageHtml rejects path traversal in coverage.lcov SF records", (context) => {
  const tempRoot = mkdtempSync(join(tmpdir(), "acme-cov-"));
  context.after(() => rmSync(tempRoot, { recursive: true, force: true }));

  const outsideFile = join(tempRoot, "secret.txt");
  writeFileSync(outsideFile, "top-secret");

  const projectRoot = join(tempRoot, "project");
  mkdirSync(projectRoot, { recursive: true });
  writeFileSync(
    join(projectRoot, "coverage.lcov"),
    "SF:../secret.txt\nDA:1,1\nLF:1\nLH:1\nend_of_record\n",
  );

  assert.throws(() => generateCoverageHtml({ rootDir: projectRoot }), /escapes|traversal/i);
});

test("generateCoverageHtml renders index.html and per-file coverage HTML", (context) => {
  const tempRoot = mkdtempSync(join(tmpdir(), "acme-cov-ok-"));
  context.after(() => rmSync(tempRoot, { recursive: true, force: true }));

  writeFileSync(join(tempRoot, "sample.js"), "export const x = 1;\n");
  writeFileSync(
    join(tempRoot, "coverage.lcov"),
    "SF:sample.js\nDA:1,1\nLF:1\nLH:1\nFNF:1\nFNH:1\nBRF:0\nBRH:0\nend_of_record\n",
  );

  const indexPath = generateCoverageHtml({ rootDir: tempRoot });
  const indexHtml = readFileSync(indexPath, "utf8");
  const fileHtml = readFileSync(join(tempRoot, "coverage", "sample.js.html"), "utf8");
  assert.match(indexHtml, /sample\.js/);
  assert.match(fileHtml, /export const x = 1;/);
});

test("generateCoverageHtml encodes special filename hrefs, escapes single quotes, and fixes nested back-links", (context) => {
  const tempRoot = mkdtempSync(join(tmpdir(), "acme-cov-nested-"));
  context.after(() => rmSync(tempRoot, { recursive: true, force: true }));

  mkdirSync(join(tempRoot, "src"), { recursive: true });
  writeFileSync(join(tempRoot, "src", "sub#1's.js"), "export const s = 'hi';\n");
  writeFileSync(
    join(tempRoot, "coverage.lcov"),
    "SF:src/sub#1's.js\nDA:1,1\nLF:1\nLH:1\nFNF:1\nFNH:1\nBRF:0\nBRH:0\nend_of_record\n",
  );

  const indexPath = generateCoverageHtml({ rootDir: tempRoot });
  const indexHtml = readFileSync(indexPath, "utf8");
  const fileHtml = readFileSync(join(tempRoot, "coverage", "src", "sub#1's.js.html"), "utf8");

  assert.match(indexHtml, /href="src\/sub%231(?:%27|&#39;)s\.js\.html"/);
  assert.match(fileHtml, /href="\.\.\/index\.html"/);
  assert.match(fileHtml, /&#39;hi&#39;/);
});
