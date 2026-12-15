import assert from "node:assert/strict";
import { mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { basename, dirname, isAbsolute, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import rubico from "rubico";
import callProp from "rubico/x/callProp.js";
import identity from "rubico/x/identity.js";
import isEmpty from "rubico/x/isEmpty.js";

const { all, and, assign, eq, filter, forEach, get, lt, map, not, or, pipe, reduce, switchCase, tap } = rubico;

const relativeTo = (baseDir) => (target) => relative(baseDir, target);
const resolveIn = (name) => (dir) => resolve(dir, name);

const isInsideOrEqual = and([
  not(eq(identity, "..")),
  not(callProp("startsWith", `..${sep}`)),
  not(isAbsolute),
]);

const isWithinDir = pipe([
  resolve,
  relativeTo,
  (toRel) => pipe([toRel, and([not(isEmpty), isInsideOrEqual])]),
]);

const isWithinOrEqualDir = pipe([
  resolve,
  relativeTo,
  (toRel) => pipe([toRel, isInsideOrEqual]),
]);

const safeResolve = (baseDir) =>
  pipe([
    (entry) => resolve(baseDir, entry),
    tap(
      switchCase([
        isWithinDir(baseDir),
        identity,
        (target) => assert(false, new Error(`Path escapes base directory: ${target}`)),
      ]),
    ),
  ]);

const safeResolveExisting = (baseDir) =>
  pipe([
    safeResolve(baseDir),
    realpathSync,
    tap(
      switchCase([
        pipe(baseDir, [realpathSync, isWithinDir]),
        identity,
        (target) => assert(false, new Error(`Path escapes base directory via symlink: ${target}`)),
      ]),
    ),
  ]);

const assertRealDirWithin = (baseDir) =>
  pipe([
    realpathSync,
    tap(
      switchCase([
        pipe(baseDir, [realpathSync, isWithinOrEqualDir]),
        identity,
        (target) => assert(false, new Error(`Output directory escapes base directory via symlink: ${target}`)),
      ]),
    ),
  ]);

const escapeHtml = pipe([
  callProp("replaceAll", "&", "&amp;"),
  callProp("replaceAll", "<", "&lt;"),
  callProp("replaceAll", ">", "&gt;"),
  callProp("replaceAll", '"', "&quot;"),
  callProp("replaceAll", "'", "&#39;"),
]);

const encodeHrefPath = pipe([
  callProp("replaceAll", "\\", "/"),
  callProp("split", "/"),
  map(encodeURIComponent),
  callProp("join", "/"),
  escapeHtml,
]);

const pct = pipe([
  switchCase([
    eq(get("found"), 0),
    () => 100,
    ({ hit, found }) => Math.round(((hit / found) * 10000)) / 100,
  ]),
]);

const toneOf = switchCase([
  lt(identity, 80),
  () => "low",
  lt(identity, 95),
  () => "mid",
  () => "high",
]);

const parseRecordLines = reduce(
  (acc, line) =>
    pipe(line, [
      switchCase([
        callProp("startsWith", "SF:"),
        () => ({ ...acc, file: line.slice(3) }),
        callProp("startsWith", "DA:"),
        () => {
          const [ln, hits] = line.slice(3).split(",").map(Number);
          return { ...acc, hits: { ...acc.hits, [ln]: hits } };
        },
        callProp("startsWith", "LF:"),
        () => ({ ...acc, lf: Number(line.slice(3)) }),
        callProp("startsWith", "LH:"),
        () => ({ ...acc, lh: Number(line.slice(3)) }),
        callProp("startsWith", "FNF:"),
        () => ({ ...acc, fnf: Number(line.slice(4)) }),
        callProp("startsWith", "FNH:"),
        () => ({ ...acc, fnh: Number(line.slice(4)) }),
        callProp("startsWith", "BRF:"),
        () => ({ ...acc, brf: Number(line.slice(4)) }),
        callProp("startsWith", "BRH:"),
        () => ({ ...acc, brh: Number(line.slice(4)) }),
        () => acc,
      ]),
    ]),
  { file: "", hits: {}, lf: 0, lh: 0, fnf: 0, fnh: 0, brf: 0, brh: 0 },
);

const parseLcov = pipe([
  callProp("split", "end_of_record"),
  map(
    pipe([
      callProp("trim"),
      switchCase([
        not(isEmpty),
        pipe([callProp("split", "\n"), map(callProp("trim")), parseRecordLines]),
        () => null,
      ]),
    ]),
  ),
  filter(Boolean),
]);

const baseCss = `
  :root { color-scheme: light; --bg: #f6f2e8; --surface: #fffdf8; --ink: #1b3228; --subtle: #506459; --rule: #e0dacb; --high: #1f5f3f; --high-bg: #e4eee6; --mid: #9b5630; --mid-bg: #f5ead8; --low: #a3262b; --low-bg: #fbeaea; }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 32px 24px; background: var(--bg); color: var(--ink); font: 14px/1.5 system-ui, -apple-system, sans-serif; }
  main { max-width: 1080px; margin: 0 auto; }
  h1 { margin: 0 0 8px; font-family: Georgia, serif; font-size: 28px; }
  .meta { margin: 0 0 20px; color: var(--subtle); }
  .card { background: var(--surface); border: 1px solid var(--rule); border-radius: 12px; overflow: hidden; }
  table { width: 100%; border-collapse: collapse; }
  th, td { padding: 10px 14px; border-bottom: 1px solid var(--rule); text-align: left; }
  th { font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--subtle); }
  tr:last-child td { border-bottom: 0; }
  tfoot td { font-weight: 700; background: #f2ede1; }
  a { color: var(--ink); font-weight: 600; text-underline-offset: 3px; }
  .pill { display: inline-block; min-width: 62px; padding: 2px 8px; border-radius: 999px; font-variant-numeric: tabular-nums; font-weight: 650; text-align: center; }
  .pill[data-tone="high"] { background: var(--high-bg); color: var(--high); }
  .pill[data-tone="mid"] { background: var(--mid-bg); color: var(--mid); }
  .pill[data-tone="low"] { background: var(--low-bg); color: var(--low); }
  .count { color: var(--subtle); font-variant-numeric: tabular-nums; margin-left: 6px; font-size: 12px; }
  .back { display: inline-block; margin-bottom: 16px; }
  pre, code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }
  .source td { padding: 1px 10px; border-bottom: 0; vertical-align: top; }
  .source .ln { width: 1%; text-align: right; color: var(--subtle); user-select: none; border-right: 1px solid var(--rule); }
  .source .hits { width: 1%; text-align: right; color: var(--subtle); user-select: none; border-right: 1px solid var(--rule); min-width: 48px; }
  .source .code { white-space: pre; }
  .source tr[data-state="hit"] { background: var(--high-bg); }
  .source tr[data-state="miss"] { background: var(--low-bg); }
`;

const metricCell = ({ hit, found }) => {
  const ratio = pct({ hit, found });
  return `<td><span class="pill" data-tone="${toneOf(ratio)}">${ratio.toFixed(2)}%</span><span class="count">${hit}/${found}</span></td>`;
};

const renderFilePage = ({ rootDir, outDir }) => (record) => {
  const target = safeResolve(outDir)(`${record.file}.html`);
  const indexTarget = resolve(outDir, "index.html");
  const backHref = pipe(target, [dirname, (dir) => relative(dir, indexTarget), encodeHrefPath]);
  return pipe(
    record.file,
    [
      safeResolveExisting(rootDir),
      (filePath) => readFileSync(filePath, "utf8"),
      callProp("split", "\n"),
      (lines) =>
        lines
          .map((line, idx) => {
            const lineNumber = idx + 1;
            const hits = record.hits[lineNumber];
            const state = hits === undefined ? "neutral" : hits > 0 ? "hit" : "miss";
            const hitText = hits === undefined ? "" : `${hits}x`;
            return `<tr data-state="${state}"><td class="ln">${lineNumber}</td><td class="hits">${hitText}</td><td class="code"><code>${escapeHtml(line)}</code></td></tr>`;
          })
          .join("\n"),
      (rows) => `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>${escapeHtml(record.file)} — Coverage</title><style>${baseCss}</style></head>
<body><main>
  <a class="back" href="${backHref}">← All files</a>
  <h1>${escapeHtml(record.file)}</h1>
  <p class="meta">Lines ${pct({ hit: record.lh, found: record.lf }).toFixed(2)}% (${record.lh}/${record.lf}) · Branches ${pct({ hit: record.brh, found: record.brf }).toFixed(2)}% (${record.brh}/${record.brf}) · Functions ${pct({ hit: record.fnh, found: record.fnf }).toFixed(2)}% (${record.fnh}/${record.fnf})</p>
  <div class="card"><table class="source"><tbody>${rows}</tbody></table></div>
</main></body></html>`,
      tap((html) => {
        const targetDir = dirname(target);
        mkdirSync(targetDir, { recursive: true });
        assertRealDirWithin(outDir)(targetDir);
        writeFileSync(target, html);
      }),
    ],
  );
};

const totalsOf = reduce(
  (acc, r) => ({
    lf: acc.lf + r.lf,
    lh: acc.lh + r.lh,
    brf: acc.brf + r.brf,
    brh: acc.brh + r.brh,
    fnf: acc.fnf + r.fnf,
    fnh: acc.fnh + r.fnh,
  }),
  { lf: 0, lh: 0, brf: 0, brh: 0, fnf: 0, fnh: 0 },
);

const renderIndexPage = ({ outDir, packageName }) => (records) =>
  pipe(
    records,
    [
      all({
        rows: map(
          (r) =>
            `<tr><td><a href="${encodeHrefPath(`${r.file}.html`)}">${escapeHtml(r.file)}</a></td>${metricCell({ hit: r.lh, found: r.lf })}${metricCell({ hit: r.brh, found: r.brf })}${metricCell({ hit: r.fnh, found: r.fnf })}</tr>`,
        ),
        totals: totalsOf,
      }),
      ({ rows, totals }) => `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>${escapeHtml(packageName)} Coverage Report</title><style>${baseCss}</style></head>
<body><main>
  <h1>${escapeHtml(packageName)} coverage</h1>
  <p class="meta">Generated from coverage.lcov · ${records.length} files</p>
  <div class="card">
    <table>
      <thead><tr><th>File</th><th>Lines</th><th>Branches</th><th>Functions</th></tr></thead>
      <tbody>${rows.join("\n")}</tbody>
      <tfoot><tr><td>Total</td>${metricCell({ hit: totals.lh, found: totals.lf })}${metricCell({ hit: totals.brh, found: totals.brf })}${metricCell({ hit: totals.fnh, found: totals.fnf })}</tr></tfoot>
    </table>
  </div>
</main></body></html>`,
      tap((html) => pipe(outDir, [resolveIn("index.html"), (p) => writeFileSync(p, html)])),
    ],
  );

export const generateCoverageHtml = ({ rootDir = process.cwd() } = {}) =>
  pipe(
    {
      rootDir,
      outDir: resolve(rootDir, "coverage"),
      packageName: basename(rootDir),
    },
    [
      tap(({ outDir }) => mkdirSync(outDir, { recursive: true })),
      assign({
        records: pipe([
          get("rootDir"),
          resolveIn("coverage.lcov"),
          (lcovPath) => readFileSync(lcovPath, "utf8"),
          parseLcov,
        ]),
      }),
      tap(({ rootDir: dir, outDir, records }) => pipe(records, [forEach(renderFilePage({ rootDir: dir, outDir }))])),
      tap(({ outDir, packageName, records }) => pipe(records, [renderIndexPage({ outDir, packageName })])),
      pipe([get("outDir"), resolveIn("index.html")]),
    ],
  );

pipe(
  process.argv[1],
  [
    tap.if(
      and([Boolean, pipe([resolve, eq(identity, fileURLToPath(import.meta.url))])]),
      () => generateCoverageHtml(),
    ),
  ],
);
