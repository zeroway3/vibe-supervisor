/**
 * 2026-11-30 "알려진 한계" 보완분 테스트:
 * 대체 TSA, 병합 커밋 기록(post-merge), 승인 서명 필수 정책, 도구 자동 문구 판정, PDF 리포트.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { requestTimestampWithFallback, type TimestampResult } from "../src/timestamp/rfc3161.js";
import { DEFAULT_CONFIG, tsaChain } from "../src/config/types.js";
import { loadConfig } from "../src/config/store.js";
import { Ledger } from "../src/ledger/db.js";
import { auditCompleteness, checkCompleteness } from "../src/ledger/completeness.js";
import { checkLedgerApprovals } from "../src/signing/approval.js";
import { parseAiTrailer } from "../src/trailer/parse.js";
import { findBrowser, htmlToPdf } from "../src/report/pdf.js";
import { renderReportHtml } from "../src/report/html.js";

const fakeToken: TimestampResult = { tokenDer: Buffer.from([1]), genTime: "2026-11-30T00:00:00.000Z", serialNumberHex: "01" };

// ── 대체 TSA ─────────────────────────────────────────────────────

test("TSA: 첫 기관이 실패하면 다음 기관으로 넘어가고, 실패 사유를 남긴다", async () => {
  const tried: string[] = [];
  const r = await requestTimestampWithFallback(Buffer.from("h"), ["https://a.example/tsr", "https://b.example/tsr"], undefined, async (_d, url) => {
    tried.push(url!);
    if (url === "https://a.example/tsr") throw new Error("fetch failed");
    return fakeToken;
  });
  assert.deepEqual(tried, ["https://a.example/tsr", "https://b.example/tsr"]);
  assert.equal(r.url, "https://b.example/tsr");
  assert.equal(r.failures.length, 1);
  assert.match(r.failures[0].error, /fetch failed/);
});

test("TSA: 모든 기관이 실패하면 기관별 사유를 모아 실패한다", async () => {
  await assert.rejects(
    requestTimestampWithFallback(Buffer.from("h"), ["https://a.example", "https://b.example"], undefined, async (_d, url) => {
      throw new Error(`down ${url}`);
    }),
    /모든 TSA 요청 실패.*down https:\/\/a\.example.*down https:\/\/b\.example/
  );
});

test("TSA: 응답이 없는 기관은 기관별 타임아웃 후 다음 기관을 시도한다", async () => {
  const r = await requestTimestampWithFallback(Buffer.from("h"), ["https://slow.example", "https://ok.example"], 50, (_d, url, signal) =>
    url === "https://slow.example"
      ? new Promise((_res, rej) =>
          signal!.addEventListener("abort", () => rej(Object.assign(new Error("aborted"), { name: "AbortError" })))
        )
      : Promise.resolve(fakeToken)
  );
  assert.equal(r.url, "https://ok.example");
  assert.match(r.failures[0].error, /50ms 안에 응답 없음/);
});

test("TSA: 모든 기관이 함께 실패해도(로컬 네트워크 끊김) 두 바퀴째에 성공하면 앵커를 받는다", async () => {
  let calls = 0;
  const r = await requestTimestampWithFallback(
    Buffer.from("h"),
    ["https://a.example", "https://b.example"],
    undefined,
    async (_d, url) => {
      calls++;
      if (calls <= 2) throw new Error("Connect Timeout Error");
      return fakeToken;
    },
    2,
    0
  );
  assert.equal(r.url, "https://a.example");
  assert.equal(r.failures.length, 2);
  assert.equal(calls, 3);
});

test("설정: 기본 TSA 순서는 FreeTSA → DigiCert, 예전 설정 파일도 대체 TSA·서명 정책 기본값을 채운다", () => {
  assert.deepEqual(tsaChain(DEFAULT_CONFIG), ["https://freetsa.org/tsr", "http://timestamp.digicert.com"]);
  const p = join(mkdtempSync(join(tmpdir(), "vs-cfg-")), "config.json");
  writeFileSync(p, JSON.stringify({ autoAnchor: { enabled: true, tsaUrl: "https://my.tsa/tsr" } }));
  const c = loadConfig(p);
  assert.deepEqual(tsaChain(c), ["https://my.tsa/tsr", "http://timestamp.digicert.com"]);
  assert.equal(c.approval.requireSignature, false);
});

// ── 승인 서명 필수 정책 ──────────────────────────────────────────

function approvalLedger() {
  const ledger = new Ledger(join(mkdtempSync(join(tmpdir(), "vs-sigreq-")), "ledger.db"));
  ledger.append({
    eventType: "approved",
    commitHash: "a".repeat(40),
    actor: "sec@example.com",
    aiTool: null,
    originConfidence: "confirmed",
    fileHashes: [],
    payload: { kind: "approved", findingId: 1, decision: "approved", note: null, ruleId: "r", file: "f", line: 1 },
  });
  const entries = ledger.all();
  ledger.close();
  return entries;
}

test("서명 필수 정책: 꺼져 있으면 서명 없는 승인은 비율로만, 켜면 정책 위반으로 표시된다", () => {
  const entries = approvalLedger();
  const off = checkLedgerApprovals(entries);
  assert.equal(off.unsigned, 1);
  assert.equal(off.signatureRequired, false);
  const on = checkLedgerApprovals(entries, undefined, true);
  assert.equal(on.signatureRequired, true);
  assert.equal(on.unsigned, 1);
});

// ── 도구 자동 문구 ───────────────────────────────────────────────

test("도구가 본문에 넣는 'Generated with Claude Code' 문구는 추정으로 판정한다", () => {
  const r = parseAiTrailer("feat: x\n\n🤖 Generated with [Claude Code](https://claude.com/claude-code)\n");
  assert.equal(r.confidence, "estimated");
  assert.equal(r.aiTool, "claude");
  assert.equal(r.originSource, "tool-marker");
});

test("설명 중간에 도구 이름이 나온 것만으로는 AI 생성으로 보지 않는다", () => {
  assert.equal(parseAiTrailer("docs: Generated with Claude Code 문구 처리 방식 정리\n").confidence, "unknown");
});

// ── 병합 커밋 기록 ───────────────────────────────────────────────

const HOOK = fileURLToPath(new URL("../src/hooks/post-commit.ts", import.meta.url));
const TSX = import.meta.resolve("tsx");

function git(cwd: string, ...args: string[]) {
  return execFileSync("git", args, { cwd, encoding: "utf-8", stdio: ["ignore", "pipe", "pipe"] }).trim();
}

function runHook(cwd: string, ...args: string[]) {
  return execFileSync(process.execPath, ["--import", TSX, HOOK, ...args], {
    cwd,
    encoding: "utf-8",
    env: { ...process.env, VS_SKIP_SCAN: "1" },
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function commitFile(repo: string, file: string, content: string, msg: string) {
  writeFileSync(join(repo, file), content);
  git(repo, "add", file);
  git(repo, "commit", "-q", "-m", msg);
  runHook(repo); // post-commit 훅 대신 직접 실행
}

function newRepo() {
  const repo = mkdtempSync(join(tmpdir(), "vs-merge-"));
  git(repo, "init", "-q", "-b", "main");
  git(repo, "config", "user.email", "dev@example.com");
  git(repo, "config", "user.name", "dev");
  git(repo, "config", "commit.gpgsign", "false");
  return repo;
}

function ledgerEntries(repo: string) {
  const l = new Ledger(join(repo, ".vibe-supervisor", "ledger.db"));
  const e = l.all();
  l.close();
  return e;
}

test("병합 커밋: post-merge 훅이 병합 커밋을 원장에 남기고, 완전성 검사에서 '기록됨'으로 센다", () => {
  const repo = newRepo();
  commitFile(repo, "a.txt", "1", "base");
  git(repo, "checkout", "-q", "-b", "feature");
  commitFile(repo, "b.txt", "2", "feature work");
  git(repo, "checkout", "-q", "main");
  commitFile(repo, "c.txt", "3", "main work");
  git(repo, "merge", "-q", "--no-ff", "-m", "merge feature", "feature");
  const out = runHook(repo, "--merge");
  assert.match(out, /병합 커밋 .* 기록 완료/);

  const head = git(repo, "rev-parse", "HEAD");
  const rec = ledgerEntries(repo).find((e) => e.commitHash === head);
  assert.ok(rec, "병합 커밋이 원장에 있어야 한다");
  assert.ok(rec!.payload?.kind === "generated" && rec!.payload.merge?.parents.length === 2);
  // 첫 부모(main) 대비 이 병합으로 들어온 파일만 기록한다.
  assert.deepEqual(rec!.fileHashes.map((f) => f.path), ["b.txt"]);

  const c = auditCompleteness(repo, ledgerEntries(repo));
  assert.equal(c.recordedMerges, 1);
  assert.equal(c.unrecordedMerges.length, 0);
  assert.equal(c.missing.length, 0);

  // 같은 병합 커밋을 다시 기록하지 않는다.
  runHook(repo, "--merge");
  assert.equal(ledgerEntries(repo).filter((e) => e.commitHash === head).length, 1);
});

test("병합 커밋: fast-forward(새 병합 커밋 없음)는 post-merge가 아무것도 기록하지 않는다", () => {
  const repo = newRepo();
  commitFile(repo, "a.txt", "1", "base");
  git(repo, "checkout", "-q", "-b", "feature");
  commitFile(repo, "b.txt", "2", "feature work");
  git(repo, "checkout", "-q", "main");
  const before = ledgerEntries(repo).length;
  git(repo, "merge", "-q", "--ff-only", "feature");
  runHook(repo, "--merge");
  assert.equal(ledgerEntries(repo).length, before);
});

test("병합 커밋: 순수 함수 판정 — 기록된 병합은 recordedMerges, 기록 없는 병합은 경고 목록", () => {
  const l = new Ledger(join(mkdtempSync(join(tmpdir(), "vs-merge-pure-")), "ledger.db"));
  const h = (c: string) => c.repeat(40);
  for (const c of ["a", "m"]) {
    l.append({ eventType: "generated", commitHash: h(c), actor: "d", aiTool: null, originConfidence: "unknown", fileHashes: [], payload: { kind: "generated", aiRatio: null, originSource: "none" } });
  }
  const mk = (c: string, parents: string[]) => ({ hash: h(c), parents, author: "d", date: "2026-11-30", subject: c });
  const history = [mk("n", [h("m"), h("x")]), mk("m", [h("a"), h("y")]), mk("a", [])];
  const r = checkCompleteness(history, new Set(history.map((x) => x.hash)), l.all(), h("a"));
  l.close();
  assert.equal(r.recordedMerges, 1);
  assert.deepEqual(r.unrecordedMerges.map((m) => m.hash), [h("n")]);
});

// ── PDF 리포트 ───────────────────────────────────────────────────

test("PDF: Edge/Chrome이 있으면 인쇄용 HTML을 PDF로 만든다", { skip: findBrowser() ? false : "브라우저 없음" }, () => {
  const out = join(mkdtempSync(join(tmpdir(), "vs-pdf-test-")), "report.pdf");
  htmlToPdf(renderReportHtml("# 바이브 슈퍼바이저 — 테스트 리포트\n\n| 항목 | 값 |\n|---|---|\n| 원장 | 정상 |\n"), out);
  assert.ok(existsSync(out));
  assert.equal(readFileSync(out).subarray(0, 5).toString(), "%PDF-");
});
