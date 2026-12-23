#!/usr/bin/env node
import { Command } from "commander";
import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Ledger } from "../ledger/db.js";
import { FindingsStore } from "../findings/store.js";
import { isSemgrepAvailable, scanAndRecord } from "../scan/run.js";
import { rulesetVersionOf } from "../scan/semgrep.js";
import { importSarif } from "../scan/sarif-import.js";
import { generateReport } from "../report/generate.js";
import { renderReportHtml } from "../report/html.js";
import { AnchorStore } from "../timestamp/store.js";
import { requestTimestampWithFallback } from "../timestamp/rfc3161.js";
import { htmlToPdf } from "../report/pdf.js";
import { tsaChain } from "../config/types.js";
import { runAudit } from "../audit.js";
import { resolveAllowedSigners, resolveSigningKey, signApproval, type ApprovalSignature } from "../signing/approval.js";
import { DECISION_LABEL, type FindingDecision } from "../report/types.js";
import { loadConfig, saveConfig } from "../config/store.js";
import type { CompletenessResult } from "../ledger/completeness.js";
import type { LedgerEntry } from "../ledger/types.js";
import { formatReviewResult, ReviewError, runReviewCommand } from "../review/cli.js";
import { renderReviewLogCsv, renderReviewLogMarkdown } from "../review/export.js";
import {
  handlePostToolUse,
  handlePreToolUse,
  handleStop,
  handleUserPromptSubmit,
  parseHookInput,
  readStdin,
  recordPromptException,
} from "../claude/runtime.js";
import {
  installClaudeHooks,
  installedEvents,
  loadSettings,
  uninstallClaudeHooks,
} from "../claude/settings.js";
import type { ReviewStatus } from "../review/status.js";

const __dirname = fileURLToPath(new URL(".", import.meta.url));
const HOOK_SCRIPT = join(__dirname, "..", "hooks", "post-commit.js");
const PREPARE_HOOK_SCRIPT = join(__dirname, "..", "hooks", "prepare-commit-msg.js");
const CLI_SCRIPT = join(__dirname, "index.js");
// 패키지 루트 기준 고정 룰셋 — repo 어디서 vibe-supervisor를 실행해도 항상
// 같은 룰 파일을 쓴다(재현성의 전제조건).
const RULESET_PATH = join(__dirname, "..", "..", "rulesets", "ko-baseline-v2.yaml");

function vsDir(repoRoot: string) {
  return join(repoRoot, ".vibe-supervisor");
}

function git(args: string[], cwd: string): string {
  return execFileSync("git", args, { cwd, encoding: "utf-8" }).trim();
}

function requireLedger(repoRoot: string): string {
  const ledgerPath = join(vsDir(repoRoot), "ledger.db");
  if (!existsSync(ledgerPath)) {
    console.error("원장이 아직 없습니다 — 커밋을 먼저 해보세요.");
    process.exit(1);
  }
  return ledgerPath;
}

function readTrustedPem(path: string | undefined): string | undefined {
  if (!path) return undefined;
  if (!existsSync(path)) {
    console.error(`신뢰 루트 인증서 파일이 없습니다: ${path}`);
    process.exit(1);
  }
  return readFileSync(path, "utf-8");
}

const short = (h: string) => h.slice(0, 8);

/** 서명 필수 여부 — 명령 옵션이나 저장소 설정(approval.requireSignature) 중 하나라도 켜져 있으면 적용. */
function requireSigned(repoRoot: string, flag: boolean | undefined): boolean {
  return Boolean(flag) || loadConfig(join(vsDir(repoRoot), "config.json")).approval.requireSignature;
}

function logDetail(e: LedgerEntry): string {
  const p = e.payload;
  if (p?.kind === "detected") return `탐지 ${p.findings.length}건`;
  if (p?.kind === "approved") return `발견사항 #${p.findingId} ${DECISION_LABEL[p.decision]}`;
  if (p?.kind === "reviewed") return `검토 ${p.decision}${p.note ? ` (${p.note})` : ""}`;
  if (p?.kind === "prompt_checked" || p?.kind === "prompt_blocked") {
    return `프롬프트 ${p.decision} 규칙 ${p.ruleIds.join(",") || "-"} hash=${p.promptHash.slice(0, 12)}…`;
  }
  if (p?.kind === "tool_blocked") return `도구 ${p.decision} ${p.toolName} 규칙 ${p.ruleIds.join(",")}`;
  if (p?.kind === "ai_edit") return `AI 편집 ${p.path} hash=${p.contentHash.slice(0, 12)}…`;
  if (p?.kind === "session_summary") {
    return `세션 요약 검사 ${p.promptChecked} 차단 ${p.promptBlocked} 도구차단 ${p.toolBlocked} 편집 ${p.aiEdits}`;
  }
  if (p?.kind === "prompt_exception") return `프롬프트 예외 hash=${p.promptHash.slice(0, 12)}…`;
  const ratio = p?.kind === "generated" && p.aiRatio !== null ? `, ratio=${p.aiRatio}` : "";
  return `${e.originConfidence}${e.aiTool ? `(${e.aiTool}${ratio})` : ""}  파일 ${e.fileHashes.length}개`;
}

function printReviews(r: ReviewStatus) {
  if (r.aiCommits === 0) {
    console.log("[6/6] (참고) AI 관여가 확인·추정된 커밋이 없습니다.");
    return;
  }
  if (r.unreviewed.length === 0) {
    console.log(`[6/6] AI 커밋 검토 OK — ${r.aiCommits}건 모두 사람 검토(approved)가 기록됨.`);
    return;
  }
  console.log(
    `[6/6] ⚠ 미검토 AI 커밋 ${r.unreviewed.length}건 / AI 커밋 ${r.aiCommits}건 — ` +
      `'vibe-supervisor review <커밋> --decision approved|rejected|pending'으로 기록하세요.`
  );
  for (const u of r.unreviewed.slice(0, 20)) {
    const last = u.lastDecision ? `마지막 결정: ${u.lastDecision}` : "검토 기록 없음";
    console.log(`      ${short(u.commitHash)}  ${u.originConfidence}${u.aiTool ? `(${u.aiTool})` : ""}  ${last}`);
  }
  if (r.unreviewed.length > 20) console.log(`      … 외 ${r.unreviewed.length - 20}건`);
}

function resolveCliJs(): string {
  if (CLI_SCRIPT.endsWith(".js") && existsSync(CLI_SCRIPT)) return CLI_SCRIPT;
  const dist = join(__dirname, "..", "..", "dist", "cli", "index.js");
  if (existsSync(dist)) return dist;
  return CLI_SCRIPT;
}

function printCompleteness(c: CompletenessResult) {
  if (c.baseline === null) {
    console.log("[4/6] (참고) 현재 브랜치 이력에 원장에 기록된 커밋이 없어 기록 누락을 확인할 범위가 없습니다.");
  } else if (c.missing.length === 0) {
    console.log(
      `[4/6] 기록 완전성 OK — 기준 커밋 ${short(c.baseline)} 이후 일반 커밋 ${c.checked}건이 모두 원장에 기록됨.`
    );
  } else {
    console.error(
      `[4/6] 원장에 기록되지 않은 커밋 ${c.missing.length}건 (기준 ${short(c.baseline)} 이후 ${c.checked}건 중) — ` +
        `훅이 없는 곳에서 만들었거나 훅을 우회한 커밋입니다:`
    );
    for (const m of c.missing.slice(0, 20)) {
      console.error(`  - ${short(m.hash)}  ${m.date.slice(0, 10)}  ${m.author}  ${m.subject}`);
    }
    if (c.missing.length > 20) console.error(`  … 외 ${c.missing.length - 20}건`);
  }

  // 아래는 실패가 아니라 확인이 필요한 경고 — verify 결과(exit code)에는 반영하지 않는다.
  if (c.recordedMerges > 0) {
    console.log(`      병합 커밋 ${c.recordedMerges}건은 병합 훅(post-merge)으로 기록됨.`);
  }
  if (c.unrecordedMerges.length > 0) {
    console.log(
      `      ⚠ 기록이 없는 병합 커밋 ${c.unrecordedMerges.length}건 — 병합 훅 설치 전이거나 다른 사본에서 만든 병합일 수 있습니다. ` +
        `병합 과정에서 코드가 바뀌지 않았는지 확인이 필요합니다. (병합 훅은 'vibe-supervisor install'을 다시 실행하면 추가됩니다)`
    );
  }
  if (c.scanGaps.length > 0) {
    console.log(
      `      ⚠ 보안 검사 기록이 없는 커밋 ${c.scanGaps.length}건 (VS_SKIP_SCAN=1, semgrep 미설치, 검사 실패 등) — ` +
        `'vibe-supervisor scan --all'로 보완하면 "이후 검사"로 표시됩니다.`
    );
    for (const g of c.scanGaps.slice(0, 10)) {
      console.log(`        ${short(g.commitHash)}: ${g.files.slice(0, 3).join(", ")}${g.files.length > 3 ? ` 외 ${g.files.length - 3}개` : ""}`);
    }
  }
  if (c.lateScanned > 0) {
    console.log(`      (참고) 커밋 시점이 아니라 이후 검사로만 확인된 커밋 ${c.lateScanned}건`);
  }
  if (c.orphaned.length > 0) {
    console.log(
      `      (참고) 원장에는 있지만 현재 이력에 없는 커밋 ${c.orphaned.length}건 — amend·rebase·reset으로 이력이 바뀐 경우입니다. ` +
        `정상 작업일 수 있지만, 기록 이후 이력이 바뀌었다는 사실은 그대로 남습니다.`
    );
  }
}

const program = new Command();
program.name("vibe-supervisor").description(
  "AI 생성 코드에 대한 감독 계층 — git 훅으로 변조 불가능한 감독 원장을 남긴다"
);

program
  .command("install")
  .description("현재 저장소에 post-commit·post-merge·prepare-commit-msg 훅을 연결한다")
  .option("--auto-anchor", "설치하면서 자동 앵커링(커밋 N건/N시간마다 TSA 등록)도 켠다")
  .action((opts) => {
    const repoRoot = git(["rev-parse", "--show-toplevel"], process.cwd());
    // worktree·core.hooksPath 설정까지 따르도록 git에게 훅 디렉터리를 묻는다.
    const hooksDir = resolve(repoRoot, git(["rev-parse", "--git-path", "hooks"], repoRoot));
    if (!existsSync(hooksDir)) mkdirSync(hooksDir, { recursive: true });
    // Windows 경로의 역슬래시는 sh에서 이스케이프로 읽히므로 슬래시로 바꾼다.
    const script = HOOK_SCRIPT.replace(/\\/g, "/");
    const prepare = PREPARE_HOOK_SCRIPT.replace(/\\/g, "/");
    const hooks: Array<{ name: string; body: string; marker: string }> = [
      { name: "post-commit", body: `#!/bin/sh\nnode "${script}"\n`, marker: script },
      { name: "post-merge", body: `#!/bin/sh\nnode "${script}" --merge\n`, marker: script },
      { name: "prepare-commit-msg", body: `#!/bin/sh\nnode "${prepare}" "$1" "$2" "$3"\n`, marker: prepare },
    ];

    let conflict = false;
    for (const h of hooks) {
      const hookPath = join(hooksDir, h.name);
      if (existsSync(hookPath)) {
        if (readFileSync(hookPath, "utf-8").includes(h.marker)) {
          console.log(`${h.name} 훅은 이미 설치돼 있습니다: ${hookPath}`);
        } else {
          conflict = true;
          console.error(
            `이미 다른 ${h.name} 훅이 있습니다 (${hookPath}). 기존 훅을 덮어쓰지 않습니다 — ` +
              `수동으로 '${h.body.split("\n")[1]}' 호출을 추가해주세요.`
          );
        }
        continue;
      }
      writeFileSync(hookPath, h.body);
      chmodSync(hookPath, 0o755);
      console.log(`${h.name} 훅을 설치했습니다: ${hookPath}`);
    }

    if (opts.autoAnchor) {
      const configPath = join(vsDir(repoRoot), "config.json");
      const config = loadConfig(configPath);
      config.autoAnchor.enabled = true;
      saveConfig(configPath, config);
      console.log(
        `자동 앵커링을 켰습니다 — 커밋 ${config.autoAnchor.everyNCommits}건 또는 ${config.autoAnchor.maxAgeHours}시간마다 ` +
          `${tsaChain(config).join(" → ")} 순서로 등록합니다.`
      );
    } else {
      console.log("(참고) 자동 앵커링은 꺼져 있습니다 — 앵커 사이 구간을 줄이려면 'vibe-supervisor config --auto-anchor on'.");
    }
    if (conflict) process.exitCode = 1;
    if (!isSemgrepAvailable()) {
      console.log("(참고) semgrep이 없어 커밋 시점 검사는 건너뜁니다. 'pip install semgrep' 또는 'docker pull semgrep/semgrep:1.95.0' 후 자동으로 동작합니다.");
    }
  });

program
  .command("verify")
  .description("원장 해시 체인 + 발견사항·승인 대조 + 외부 타임스탬프 서명 + git 이력 대비 기록 누락 + 승인 서명까지 검증한다")
  .option("--tsa-ca <pem>", "TSA 신뢰 루트 인증서(PEM). 주면 서명자 인증서 체인까지 확인한다")
  .option("--since <commit>", "완전성 검사 기준 커밋(포함). 생략하면 원장에 기록된 가장 오래된 커밋부터 본다")
  .option(
    "--allowed-signers <file>",
    "승인자 SSH 키 목록(ssh-keygen ALLOWED SIGNERS 형식). 없으면 git config gpg.ssh.allowedSignersFile을 쓴다"
  )
  .option("--require-signed-approvals", "서명 없이 기록된 승인도 실패로 본다 (config의 approval.requireSignature가 켜져 있으면 자동 적용)")
  .action(async (opts) => {
    const repoRoot = git(["rev-parse", "--show-toplevel"], process.cwd());
    requireLedger(repoRoot);
    const audit = await runAudit(repoRoot, readTrustedPem(opts.tsaCa), {
      since: opts.since,
      allowedSignersFile: resolveAllowedSigners(repoRoot, opts.allowedSigners),
      requireSignedApprovals: requireSigned(repoRoot, opts.requireSignedApprovals),
    });

    // 1) 해시 체인
    if (audit.integrity.ok) {
      console.log(`[1/6] 체인 무결성 OK — 원장 ${audit.entries.length}건, 변조 흔적 없음.`);
    } else {
      console.error(`[1/6] 체인 깨짐 — id=${audit.integrity.brokenAtId} 이후 기록이 원래 해시와 안 맞습니다.`);
    }

    // 2) findings.db는 체인 밖이라, 체인에 고정된 탐지·승인 기록과 대조한다.
    const cc = audit.crossCheck;
    if (cc.issues.length === 0) {
      console.log(
        `[2/6] 발견사항·승인 대조 OK — ${cc.verified}건 원장과 일치` +
          `${cc.unverifiable > 0 ? ` (구버전 기록 ${cc.unverifiable}건은 대조 근거 없음)` : ""}.`
      );
    } else {
      console.error(`[2/6] 발견사항·승인 기록 불일치 ${cc.issues.length}건:`);
      for (const i of cc.issues) console.error(`  - 발견사항 #${i.findingId}: ${i.message}`);
    }

    // 3) 앵커: 저장된 TSA 토큰의 서명을 검증하고, 서명된 해시가 "지금 원장"의
    // 해당 레코드 해시와 같은지 본다. 원장을 통째로 다시 만들면(Q4-2에서 스스로
    // 짚은 구멍) 체인은 내부적으로 일관돼도 여기서 걸린다. anchors.db까지
    // 같이 고쳐도 TSA 서명은 다시 만들 수 없어서 걸린다.
    if (audit.anchorChecks.length === 0) {
      console.log("[3/6] (참고) 외부 타임스탬프 앵커가 아직 없습니다 — 'vibe-supervisor anchor'로 추가할 수 있습니다.");
    } else {
      for (const a of audit.anchorChecks) {
        if (a.token.ok) continue;
        console.error(
          `[3/6] 앵커 #${a.anchor.id} 실패 — 원장 #${a.anchor.ledgerEntryId}: ${a.token.message} ` +
            `이 시점 이전 기록이 나중에 다시 생성됐거나 앵커가 조작됐을 가능성이 있습니다.`
        );
      }
      const passed = audit.anchorChecks.filter((a) => a.token.ok);
      if (passed.length === audit.anchorChecks.length) {
        const latest = passed[passed.length - 1].token;
        console.log(
          `[3/6] 외부 타임스탬프 앵커 ${passed.length}건 서명·해시 모두 일치 — ` +
            `가장 최근 앵커(${latest.genTime}, 서명자 ${latest.signer}) 시점까지는 소급 재생성되지 않았음을 확인.`
        );
        if (!latest.chainChecked) {
          console.log("      (참고) TSA 인증서 체인은 확인하지 않았습니다 — '--tsa-ca <루트인증서.pem>'으로 확인할 수 있습니다.");
        }
      }
    }

    // 4) 완전성: 체인은 "있는 기록을 고치지 않았다"만 보장한다. 훅을 거치지 않은
    // 커밋은 애초에 기록이 없으므로, git 이력과 대조해 빠진 커밋을 찾는다.
    printCompleteness(audit.completeness);

    // 5) 승인 서명: 체인은 "기록이 안 바뀌었다"까지만 보장한다. 서명은 "그 기록을
    // actor의 키 소유자가 만들었다"를 보탠다. 서명 없는 승인은 실패가 아니라 비율로 알린다.
    const sigs = audit.approvalSignatures;
    if (sigs.total === 0) {
      console.log("[5/6] (참고) 승인 기록이 아직 없습니다.");
    } else {
      for (const f of sigs.failed) {
        console.error(`[5/6] 승인 서명 실패 — 원장 #${f.entryId} (발견사항 #${f.findingId}, ${f.actor}): ${f.check!.message}`);
      }
      if (sigs.signatureRequired && sigs.unsigned > 0) {
        const unsignedIds = sigs.checks.filter((c) => !c.check).map((c) => `#${c.entryId}`);
        console.error(
          `[5/6] 서명 필수 정책 위반 — 서명 없이 기록된 승인 ${sigs.unsigned}건 (원장 ${unsignedIds.slice(0, 10).join(", ")}` +
            `${unsignedIds.length > 10 ? " …" : ""}).`
        );
      }
      if (sigs.failed.length === 0) {
        const trust = sigs.allowedSignersUsed
          ? `그중 ${sigs.trusted}건은 허용 서명자 목록의 본인 키로 확인`
          : "키 소유자 확인은 안 함 — '--allowed-signers <파일>'로 확인할 수 있습니다";
        console.log(
          `[5/6] 승인 서명 — ${sigs.total}건 중 ${sigs.good}건 서명 유효 (${trust})` +
            `${sigs.unsigned > 0 ? `, ${sigs.unsigned}건은 서명 없이 기록됨(이메일 자기신고)` : ""}.`
        );
      }
    }

    printReviews(audit.reviews);

    if (!audit.ok) process.exit(1);
  });

program
  .command("anchor")
  .description("원장 체인의 현재 끝 해시를 외부 RFC3161 타임스탬프 기관(TSA)에 등록한다 — 소급 재생성 방지용")
  .option("--tsa <url>", "이 TSA 한 곳만 쓴다. 생략하면 설정의 TSA 목록(기본 FreeTSA → DigiCert)을 차례로 시도한다")
  .action(async (opts) => {
    const repoRoot = git(["rev-parse", "--show-toplevel"], process.cwd());
    const ledgerPath = requireLedger(repoRoot);

    const ledger = new Ledger(ledgerPath);
    const entries = ledger.all();
    const integrity = ledger.verify();
    ledger.close();

    if (entries.length === 0) {
      console.error("원장에 기록이 없습니다.");
      process.exit(1);
    }
    // 이미 깨진 체인에 도장을 찍으면 "깨진 상태"를 외부 기관이 보증해주는 꼴이 된다.
    if (!integrity.ok) {
      console.error(`체인이 깨져 있어 앵커를 등록하지 않습니다 (id=${integrity.brokenAtId}). 'verify'로 먼저 확인하세요.`);
      process.exit(1);
    }
    const tip = entries[entries.length - 1];

    const config = loadConfig(join(vsDir(repoRoot), "config.json"));
    const chain: string[] = opts.tsa ? [opts.tsa] : tsaChain(config);
    console.log(
      `[vibe-supervisor] ${chain[0]}에 원장 #${tip.id}(hash=${tip.hash.slice(0, 16)}…) 타임스탬프 요청 중` +
        `${chain.length > 1 ? ` (실패 시 ${chain.slice(1).join(", ")})` : ""}...`
    );
    try {
      // 기관마다 requestTimestamp 안에서 nonce·imprint·서명을 확인한 토큰만 돌려준다.
      // 수동 실행이라 커밋 훅보다 넉넉하게 기다린다(기관당 20초, 목록 전체 2바퀴).
      const { result, url, failures } = await requestTimestampWithFallback(
        Buffer.from(tip.hash, "utf-8"),
        chain,
        20_000,
        undefined,
        2
      );
      for (const f of failures) console.warn(`[vibe-supervisor] ${f.url} 실패 — 다음 TSA로 넘어갑니다: ${f.error}`);

      const anchorStore = new AnchorStore(join(vsDir(repoRoot), "anchors.db"));
      const anchor = anchorStore.save({
        ledgerEntryId: tip.id,
        anchoredHash: tip.hash,
        tsaUrl: url,
        genTime: result.genTime,
        serialNumber: result.serialNumberHex,
        tokenDer: result.tokenDer,
      });
      anchorStore.close();

      console.log(
        `[vibe-supervisor] 앵커 #${anchor.id} 저장 완료 — ${url}가 ${result.genTime}에 서명 ` +
          `(serial=${result.serialNumberHex}, 서명·nonce 검증 통과). 'verify'로 언제든 재확인 가능.`
      );
    } catch (err: any) {
      console.error(`타임스탬프 요청 실패: ${err.message}`);
      process.exit(1);
    }
  });

program
  .command("config")
  .description("자동 앵커링 설정을 보거나 바꾼다 (.vibe-supervisor/config.json)")
  .option("--auto-anchor <on|off>", "커밋 시 조건 충족하면 자동으로 anchor를 실행할지")
  .option("--every-n-commits <n>", "마지막 앵커 이후 이만큼 커밋이 쌓이면 자동 앵커링", Number)
  .option("--max-age-hours <n>", "마지막 앵커 이후 이만큼 시간이 지나면 자동 앵커링", Number)
  .option("--tsa <url>", "앵커링에 먼저 쓸 TSA URL")
  .option("--fallback-tsa <urls>", "먼저 쓸 TSA가 실패하면 차례로 시도할 TSA 목록(쉼표 구분, 빈 값이면 대체 없음)")
  .option("--require-approval-signature <on|off>", "켜면 SSH 서명 없는 승인은 기록하지 않고, verify도 서명 없는 승인을 실패로 본다")
  .option("--claude-hooks-mode <block|warn>", "Claude Code 가드레일 모드 (기본 block)")
  .action((opts) => {
    const repoRoot = git(["rev-parse", "--show-toplevel"], process.cwd());
    const configPath = join(vsDir(repoRoot), "config.json");
    const config = loadConfig(configPath);

    let changed = false;
    if (opts.autoAnchor !== undefined) {
      if (opts.autoAnchor !== "on" && opts.autoAnchor !== "off") {
        console.error("--auto-anchor는 on 또는 off만 됩니다.");
        process.exit(1);
      }
      config.autoAnchor.enabled = opts.autoAnchor === "on";
      changed = true;
    }
    if (opts.everyNCommits !== undefined) {
      config.autoAnchor.everyNCommits = opts.everyNCommits;
      changed = true;
    }
    if (opts.maxAgeHours !== undefined) {
      config.autoAnchor.maxAgeHours = opts.maxAgeHours;
      changed = true;
    }
    if (opts.tsa !== undefined) {
      config.autoAnchor.tsaUrl = opts.tsa;
      changed = true;
    }
    if (opts.fallbackTsa !== undefined) {
      config.autoAnchor.fallbackTsaUrls = String(opts.fallbackTsa)
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      changed = true;
    }
    if (opts.requireApprovalSignature !== undefined) {
      if (opts.requireApprovalSignature !== "on" && opts.requireApprovalSignature !== "off") {
        console.error("--require-approval-signature는 on 또는 off만 됩니다.");
        process.exit(1);
      }
      config.approval.requireSignature = opts.requireApprovalSignature === "on";
      changed = true;
    }
    if (opts.claudeHooksMode !== undefined) {
      if (opts.claudeHooksMode !== "block" && opts.claudeHooksMode !== "warn") {
        console.error("--claude-hooks-mode는 block 또는 warn만 됩니다.");
        process.exit(1);
      }
      config.claudeHooks.mode = opts.claudeHooksMode;
      changed = true;
    }

    if (changed) {
      saveConfig(configPath, config);
      console.log(`설정을 저장했습니다: ${configPath}`);
    }

    console.log(JSON.stringify(config, null, 2));
    if (!config.autoAnchor.enabled) {
      console.log(
        "\n자동 앵커링이 꺼져 있습니다 — 기본값은 off이며, 매 커밋마다 네트워크 호출이 " +
          "생기는 걸 원치 않는 저장소에서의 안전한 기본 동작입니다. " +
          "켜려면: vibe-supervisor config --auto-anchor on"
      );
    }
  });

program
  .command("log")
  .description("원장에 쌓인 기록을 최근순으로 보여준다")
  .action(() => {
    const repoRoot = git(["rev-parse", "--show-toplevel"], process.cwd());
    const ledger = new Ledger(requireLedger(repoRoot));
    const entries = ledger.all();
    ledger.close();

    for (const e of entries.slice().reverse()) {
      console.log(
        `#${e.id}  ${e.timestamp}  ${e.eventType.padEnd(16)} ${e.commitHash.slice(0, 8)}  ${e.actor}  ${logDetail(e)}  hash=${e.hash.slice(0, 12)}…`
      );
    }
  });

program
  .command("scan")
  .description("고정 룰셋(rulesets/ko-baseline-v2.yaml)으로 저장소를 검사하고 발견사항을 원장에 남긴다")
  .option("--all", "변경 파일이 아니라 저장소 전체를 검사한다 (기본: HEAD 커밋에서 바뀐 파일만 증분 검사)")
  .action((opts) => {
    const repoRoot = git(["rev-parse", "--show-toplevel"], process.cwd());
    const commitHash = git(["rev-parse", "HEAD"], repoRoot);

    if (!isSemgrepAvailable()) {
      console.error("semgrep을 찾을 수 없습니다 — 'pip install semgrep' 또는 'docker pull semgrep/semgrep:1.95.0'을 실행하세요.");
      process.exit(1);
    }

    let targetFiles: string[] | undefined;
    let recordFiles: string[] | undefined;
    if (!opts.all) {
      targetFiles = git(
        ["diff-tree", "--no-commit-id", "--name-only", "-r", "--root", "--diff-filter=d", commitHash],
        repoRoot
      )
        .split("\n")
        .filter(Boolean);
      if (targetFiles.length === 0) {
        console.log("변경된 파일이 없습니다 — --all로 전체 검사를 하려면 옵션을 추가하세요.");
        return;
      }
    } else {
      // 실제 스캔은 그대로 semgrep의 gitignore-aware 전체 순회(".")에 맡기되
      // (targetFiles는 undefined로 둔다), "무엇을 봤는지"는 git이 보는 파일
      // 목록으로 따로 기록한다 — 이게 없으면 전체 검사는 나중에 재검사 근거로
      // 못 쓰인다(ledger/rescan.ts 참고).
      recordFiles = git(["ls-files", "--cached", "--others", "--exclude-standard"], repoRoot)
        .split("\n")
        .filter(Boolean);
    }

    console.log(`[vibe-supervisor] semgrep 스캔 중... (${targetFiles ? `${targetFiles.length}개 파일, 증분` : "저장소 전체"})`);
    const actor = git(["config", "user.email"], repoRoot) || "unknown";
    const { findings, ruleset } = scanAndRecord(repoRoot, RULESET_PATH, commitHash, actor, targetFiles, recordFiles);

    console.log(
      `[vibe-supervisor] 스캔 완료 — 발견 ${findings.length}건 ` +
        `(룰셋 ${ruleset.version}, hash=${ruleset.hash.slice(0, 12)}…)`
    );
    for (const f of findings) {
      console.log(`  #${f.id} [${f.severity}] ${f.ruleId}  ${f.file}:${f.line}  — ${f.ismspClause}`);
    }
  });

program
  .command("import-sarif <sarifFile>")
  .description("semgrep이 아닌 외부 SAST/DAST 도구의 SARIF 결과를 발견사항·원장에 편입시킨다")
  .option("--tool <name>", "도구 이름(생략 시 SARIF의 tool.driver.name을 사용)")
  .action((sarifFile, opts) => {
    const repoRoot = git(["rev-parse", "--show-toplevel"], process.cwd());
    const commitHash = git(["rev-parse", "HEAD"], repoRoot);
    const actor = git(["config", "user.email"], repoRoot) || "unknown";

    let result: ReturnType<typeof importSarif>;
    try {
      result = importSarif(repoRoot, sarifFile, commitHash, actor, opts.tool);
    } catch (err: any) {
      console.error(`SARIF 가져오기 실패: ${err.message}`);
      process.exit(1);
    }

    console.log(
      `[vibe-supervisor] ${result.info.toolName} 결과 가져오기 완료 — 발견 ${result.findings.length}건 ` +
        `(파일 hash=${result.info.fileHash.slice(0, 12)}…)`
    );
    for (const f of result.findings) {
      console.log(`  #${f.id} [${f.severity}] ${f.ruleId}  ${f.file}:${f.line}  — ${f.ismspClause}`);
    }
    console.log(
      "  → 어떤 파일을 스캔했는지는 통제할 수 없어 재검사 근거로는 쓰이지 않습니다 — " +
        "'approve <번호> [--fixed | --exception]'으로 직접 처리하세요."
    );
  });

program
  .command("approve <findingId>")
  .description("미승인 발견사항을 조치 완료·승인·예외 중 하나로 처리하고, 그 행위를 원장에 기록한다")
  .option("--fixed", "코드를 고쳐 해소했다고 기록한다 (무엇을 고쳤는지 --note로 반드시 남길 것)")
  .option("--exception", "고치지 않고 예외로 둔다고 기록한다 (사유를 --note로 반드시 남길 것)")
  .option("--note <text>", "조치 내용 / 승인·예외 사유")
  .option(
    "--sign-key <path>",
    "이 SSH 키로 승인 행위에 서명한다. 생략하면 git의 커밋 서명 설정(gpg.format=ssh, user.signingkey)을 따른다"
  )
  .action((findingIdArg, opts) => {
    const repoRoot = git(["rev-parse", "--show-toplevel"], process.cwd());
    const findingId = Number(findingIdArg);
    if (opts.fixed && opts.exception) {
      console.error("--fixed와 --exception은 함께 쓸 수 없습니다.");
      process.exit(1);
    }
    const status: FindingDecision = opts.fixed ? "fixed" : opts.exception ? "exception" : "approved";
    const note: string | null = opts.note?.trim() || null;

    if (status !== "approved" && !note) {
      console.error(
        `${DECISION_LABEL[status]}는 ${status === "fixed" ? "조치 내용" : "사유"}이 필수입니다 — --note "..."를 함께 입력하세요.`
      );
      process.exit(1);
    }

    const findingsStore = new FindingsStore(join(vsDir(repoRoot), "findings.db"));
    const target = findingsStore.get(findingId);
    if (!target) {
      findingsStore.close();
      console.error(`발견사항 #${findingIdArg}을(를) 찾을 수 없습니다.`);
      process.exit(1);
    }
    const actor = git(["config", "user.email"], repoRoot) || "unknown";
    const commitHash = git(["rev-parse", "HEAD"], repoRoot);

    // 서명 키가 설정돼 있으면 서명한다. 실패하면 승인 자체를 멈춘다 — 서명하려던
    // 승인이 조용히 미서명으로 남으면 "서명된 줄 알았다"가 된다.
    const signingKey = resolveSigningKey(repoRoot, opts.signKey);
    if (!signingKey && requireSigned(repoRoot, false)) {
      findingsStore.close();
      console.error(
        "이 저장소는 승인 서명이 필수입니다(config approval.requireSignature) — " +
          "'--sign-key <SSH 개인키 경로>'를 주거나 git 커밋 서명 설정(gpg.format=ssh, user.signingkey)을 해주세요."
      );
      process.exit(1);
    }
    let signature: ApprovalSignature | undefined;
    if (signingKey) {
      try {
        signature = signApproval(signingKey, {
          findingId,
          decision: status,
          note,
          ruleId: target.ruleId,
          file: target.file,
          line: target.line,
          actor,
          commitHash,
        });
      } catch (e) {
        findingsStore.close();
        const err = e as { stderr?: string; message?: string };
        console.error(
          `승인 서명에 실패해 기록하지 않았습니다 (키: ${signingKey}): ${(err.stderr || err.message || "").trim()}\n` +
            "ssh-agent에 키가 있는지, 경로가 맞는지 확인하세요."
        );
        process.exit(1);
      }
    }

    // 원장에 먼저 남기고 DB를 바꾼다 — 반대 순서면 DB만 바뀌고 원장 기록이
    // 빠지는 경우가 생겨, verify가 그걸 "DB 직접 수정"으로 오인한다.
    const ledger = new Ledger(join(vsDir(repoRoot), "ledger.db"));
    ledger.append({
      eventType: status === "fixed" ? "fixed" : "approved",
      commitHash,
      actor,
      aiTool: null,
      originConfidence: "confirmed",
      fileHashes: [],
      payload: {
        kind: "approved",
        findingId,
        decision: status,
        note,
        ruleId: target.ruleId,
        file: target.file,
        line: target.line,
        ...(signature ? { signature } : {}),
      },
    });
    ledger.close();

    findingsStore.approve(findingId, status, actor, note ?? undefined);
    findingsStore.close();

    console.log(
      `[vibe-supervisor] 발견사항 #${findingIdArg} — ${DECISION_LABEL[status]} 기록 완료 (${actor}` +
        `${signature ? `, SSH 서명 ${signature.fingerprint}` : ", 서명 없음"})`
    );
  });

program
  .command("report")
  .description("지금까지 쌓인 실제 원장·발견사항으로 감독 리포트를 생성한다")
  .option(
    "-o, --output <path>",
    "출력 파일 경로. 확장자가 .html이면 인쇄용 HTML, .pdf면 PDF(PC의 Edge/Chrome으로 변환), 그 외는 마크다운",
    "vibe-supervisor-report.md"
  )
  .option("--tsa-ca <pem>", "TSA 신뢰 루트 인증서(PEM). 주면 앵커 검증에 인증서 체인까지 포함한다")
  .option("--since <commit>", "기록 완전성 검사 기준 커밋(포함). 생략하면 원장에 기록된 가장 오래된 커밋부터 본다")
  .option("--allowed-signers <file>", "승인자 SSH 키 목록. 주면 승인 서명이 본인 키인지까지 확인해 표기한다")
  .option("--require-signed-approvals", "서명 없이 기록된 승인을 정책 위반으로 표기한다 (config의 approval.requireSignature가 켜져 있으면 자동 적용)")
  .action(async (opts) => {
    const repoRoot = git(["rev-parse", "--show-toplevel"], process.cwd());
    requireLedger(repoRoot);
    const audit = await runAudit(repoRoot, readTrustedPem(opts.tsaCa), {
      since: opts.since,
      allowedSignersFile: resolveAllowedSigners(repoRoot, opts.allowedSigners),
      requireSignedApprovals: requireSigned(repoRoot, opts.requireSignedApprovals),
    });

    const repoName = (() => {
      try {
        // origin이 없는 저장소(로컬 전용 데모 등)가 흔해서, 실패를 정상 경로로
        // 취급하고 stderr도 흘리지 않는다 — git()은 에러를 그대로 보여주는
        // 용도라 여기선 안 씀.
        return execFileSync("git", ["remote", "get-url", "origin"], {
          cwd: repoRoot,
          encoding: "utf-8",
          stdio: ["ignore", "pipe", "ignore"],
        })
          .trim()
          .replace(/^.*[:/]([^/]+\/[^/]+?)(\.git)?$/, "$1");
      } catch {
        return repoRoot.split("/").pop() ?? repoRoot;
      }
    })();

    const timestamps = audit.entries.map((e) => e.timestamp).sort();

    // 룰셋 hash는 가장 최근 스캔 기준 — findings가 전부 같은 룰셋 파일에서
    // 나왔다는 전제(파일이 바뀌면 다음 scan부터 새 해시가 찍힌다).
    const rulesetHash = existsSync(RULESET_PATH)
      ? createHash("sha256").update(readFileSync(RULESET_PATH)).digest("hex")
      : "unknown";

    const report = generateReport(
      {
        repoName,
        periodStart: timestamps[0]?.slice(0, 10) ?? "-",
        periodEnd: timestamps[timestamps.length - 1]?.slice(0, 10) ?? "-",
        ruleset: { version: rulesetVersionOf(RULESET_PATH), hash: rulesetHash },
        findings: audit.findings,
        isSample: false,
      },
      audit
    );

    if (/\.pdf$/i.test(opts.output)) {
      try {
        htmlToPdf(renderReportHtml(report), opts.output);
      } catch (err: any) {
        console.error(`PDF 생성 실패: ${err.message}`);
        process.exit(1);
      }
    } else {
      writeFileSync(opts.output, /\.html?$/i.test(opts.output) ? renderReportHtml(report) : report);
    }
    console.log(
      `[vibe-supervisor] 리포트 생성 완료: ${opts.output} ` +
        `(실데이터 — 원장 ${audit.entries.length}건, 발견사항 ${audit.findings.length}건, 검증 ${audit.ok ? "통과" : "실패 항목 있음"})`
    );
  });

program
  .command("review <commit>")
  .description("커밋의 AI 생성 코드에 대한 사람 검토(승인·반려·보류)를 원장에 기록한다")
  .requiredOption("--decision <decision>", "approved | rejected | pending")
  .option("--note <text>", "검토 사유")
  .action((commit, opts) => {
    const repoRoot = git(["rev-parse", "--show-toplevel"], process.cwd());
    requireLedger(repoRoot);
    try {
      const entry = runReviewCommand({
        repoRoot,
        commit,
        decision: opts.decision,
        note: opts.note,
      });
      console.log(formatReviewResult(entry));
    } catch (e) {
      if (e instanceof ReviewError) {
        console.error(e.message);
        process.exit(1);
      }
      throw e;
    }
  });

program
  .command("review-log")
  .description("커밋별 AI 출처와 사람 검토 결정을 마크다운 또는 CSV로 내보낸다")
  .option("-o, --output <path>", "출력 파일. 확장자가 .csv면 CSV, 그 외는 마크다운", "vibe-supervisor-review-log.md")
  .action((opts) => {
    const repoRoot = git(["rev-parse", "--show-toplevel"], process.cwd());
    const ledger = new Ledger(requireLedger(repoRoot));
    const entries = ledger.all();
    ledger.close();
    const repoName = repoRoot.split("/").pop() ?? repoRoot;
    const body = /\.csv$/i.test(opts.output) ? renderReviewLogCsv(entries) : renderReviewLogMarkdown(entries, repoName);
    writeFileSync(opts.output, body);
    console.log(`[vibe-supervisor] 검토 기록 내보내기 완료: ${opts.output}`);
  });

program
  .command("prompt-exception <promptHash>")
  .description("차단된 프롬프트 해시를 로컬에서 예외 승인한다. 원장에는 해시와 사유만 남긴다")
  .requiredOption("--note <text>", "예외 사유")
  .action((promptHash, opts) => {
    const repoRoot = git(["rev-parse", "--show-toplevel"], process.cwd());
    const actor = git(["config", "user.email"], repoRoot) || "unknown";
    try {
      recordPromptException(repoRoot, promptHash, opts.note, actor);
      console.log(`[vibe-supervisor] 프롬프트 예외 승인 완료 — hash=${promptHash.slice(0, 12)}… (${actor})`);
    } catch (e: any) {
      console.error(e.message);
      process.exit(1);
    }
  });

const claudeHooks = program.command("claude-hooks").description("Claude Code 훅을 .claude/settings.json에 설치·조회·제거한다");

claudeHooks
  .command("install")
  .description("기존 설정을 보존한 채 VibeSupervisor 훅을 병합한다 (다시 실행해도 중복되지 않음)")
  .option("--mode <block|warn>", "가드레일 모드. 기본 block", "block")
  .action((opts) => {
    const repoRoot = git(["rev-parse", "--show-toplevel"], process.cwd());
    if (opts.mode !== "block" && opts.mode !== "warn") {
      console.error("--mode는 block 또는 warn만 됩니다.");
      process.exit(1);
    }
    const configPath = join(vsDir(repoRoot), "config.json");
    const config = loadConfig(configPath);
    config.claudeHooks.mode = opts.mode;
    saveConfig(configPath, config);
    const { path } = installClaudeHooks(repoRoot, resolveCliJs());
    console.log(`Claude Code 훅을 설치했습니다: ${path} (모드: ${opts.mode})`);
    console.log("기존 사용자 훅과 설정은 그대로 두었습니다. 제거: vibe-supervisor claude-hooks uninstall");
  });

claudeHooks
  .command("status")
  .description("설치된 VibeSupervisor Claude Code 훅과 가드레일 모드를 보여준다")
  .action(() => {
    const repoRoot = git(["rev-parse", "--show-toplevel"], process.cwd());
    const settings = loadSettings(repoRoot);
    const events = installedEvents(settings);
    const mode = loadConfig(join(vsDir(repoRoot), "config.json")).claudeHooks.mode;
    if (events.length === 0) {
      console.log("Claude Code 훅이 설치되어 있지 않습니다. 'vibe-supervisor claude-hooks install'로 설치하세요.");
      return;
    }
    console.log(`Claude Code 훅: ${events.join(", ")} (모드: ${mode})`);
  });

claudeHooks
  .command("uninstall")
  .description("VibeSupervisor가 넣은 Claude Code 훅만 제거하고 다른 설정은 유지한다")
  .action(() => {
    const repoRoot = git(["rev-parse", "--show-toplevel"], process.cwd());
    const { path } = uninstallClaudeHooks(repoRoot);
    console.log(`Claude Code 훅을 제거했습니다: ${path}`);
  });

program
  .command("hook <event>")
  .description("Claude Code 훅 핸들러. stdin으로 훅 JSON을 읽고 로컬에서만 판정한다")
  .action(async (event: string) => {
    let input;
    try {
      input = parseHookInput(await readStdin());
    } catch {
      console.error("[vibe-supervisor] 훅 입력 JSON을 읽지 못했습니다.");
      process.exit(0);
    }
    const cwd = input.cwd || process.cwd();
    const result =
      event === "user-prompt-submit"
        ? handleUserPromptSubmit(input, cwd)
        : event === "pre-tool-use"
          ? handlePreToolUse(input, cwd)
          : event === "post-tool-use"
            ? handlePostToolUse(input, cwd)
            : event === "stop"
              ? handleStop(input, cwd)
              : { exitCode: 0, stdout: "", stderr: `[vibe-supervisor] 알 수 없는 훅 이벤트: ${event}\n` };
    if (result.stdout) process.stdout.write(result.stdout.endsWith("\n") ? result.stdout : result.stdout + "\n");
    if (result.stderr) process.stderr.write(result.stderr);
    process.exit(result.exitCode);
  });

program.parseAsync();
