import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Ledger } from "../src/ledger/db.js";
import { isRmRfRoot, scanPrompt, scanShellCommand, scanToolUse } from "../src/claude/guardrail.js";
import { installClaudeHooks, uninstallClaudeHooks, loadSettings, installedEvents } from "../src/claude/settings.js";
import {
  handlePostToolUse,
  handlePreToolUse,
  handleStop,
  handleUserPromptSubmit,
  recordPromptException,
} from "../src/claude/runtime.js";
import { sha256Hex } from "../src/claude/hash.js";
import { appendTrailer, shouldAppendAiTrailer } from "../src/hooks/prepare-commit-msg.js";
import { saveConfig } from "../src/config/store.js";
import { DEFAULT_CONFIG } from "../src/config/types.js";

const TSX = import.meta.resolve("tsx");
const CLI = fileURLToPath(new URL("../src/cli/index.ts", import.meta.url));
const PREPARE = fileURLToPath(new URL("../src/hooks/prepare-commit-msg.ts", import.meta.url));
const POST = fileURLToPath(new URL("../src/hooks/post-commit.ts", import.meta.url));

function tmp(): string {
  return mkdtempSync(join(tmpdir(), "vs-claude-"));
}

function git(cwd: string, ...args: string[]): string {
  return execFileSync("git", args, { cwd, encoding: "utf-8", stdio: ["ignore", "pipe", "pipe"] }).trim();
}

function initRepo(): string {
  const repo = tmp();
  git(repo, "init", "-q", "-b", "main");
  git(repo, "config", "user.email", "dev@example.com");
  git(repo, "config", "user.name", "dev");
  git(repo, "config", "commit.gpgsign", "false");
  writeFileSync(join(repo, "README.md"), "hello\n");
  git(repo, "add", "README.md");
  git(repo, "commit", "-q", "-m", "init");
  mkdirSync(join(repo, ".vibe-supervisor"), { recursive: true });
  saveConfig(join(repo, ".vibe-supervisor", "config.json"), structuredClone(DEFAULT_CONFIG));
  return repo;
}

function ledgerAll(repo: string) {
  const l = new Ledger(join(repo, ".vibe-supervisor", "ledger.db"));
  const e = l.all();
  const v = l.verify();
  l.close();
  return { entries: e, verify: v };
}

function runCli(cwd: string, args: string[], stdin?: string) {
  return execFileSync(process.execPath, ["--import", TSX, CLI, ...args], {
    cwd,
    encoding: "utf-8",
    input: stdin,
    stdio: ["pipe", "pipe", "pipe"],
  });
}

test("가드레일: 프롬프트에서 키·주민번호·이메일을 찾고 원문 규칙은 ID만 돌려준다", () => {
  const hits = scanPrompt("key=AKIAIOSFODNN7EXAMPLE rrn 900101-1234567 mail dev@example.com");
  const ids = hits.map((h) => h.ruleId);
  assert.ok(ids.includes("secret.aws-access-key"));
  assert.ok(ids.includes("pii.kr-rrn"));
  assert.ok(ids.includes("pii.email"));
});

test("가드레일: rm -rf / 는 끝 슬래시에서도 잡히고, git push --force 도 잡힌다", () => {
  assert.equal(isRmRfRoot("rm -rf /"), true);
  assert.equal(isRmRfRoot("sudo rm -rf /"), true);
  assert.equal(isRmRfRoot("rm -rf /tmp/project"), false);
  assert.ok(scanShellCommand("git push --force origin main").some((h) => h.ruleId === "shell.git-push-force"));
  assert.ok(scanShellCommand("git reset --hard HEAD").some((h) => h.ruleId === "shell.git-reset-hard"));
  assert.ok(scanToolUse("Read", { file_path: "/repo/.env" }).some((h) => h.ruleId === "file.sensitive-read"));
});

test("UserPromptSubmit: 비밀 프롬프트는 차단하고 원장에는 해시·규칙만 남긴다", () => {
  const repo = initRepo();
  const prompt = "여기 AWS 키 AKIAIOSFODNN7EXAMPLE 를 넣어줘";
  const result = handleUserPromptSubmit(
    {
      session_id: "sess-1",
      cwd: repo,
      hook_event_name: "UserPromptSubmit",
      prompt,
    },
    repo
  );
  const json = JSON.parse(result.stdout);
  assert.equal(json.decision, "block");
  assert.equal(json.hookSpecificOutput.suppressOriginalPrompt, true);
  assert.ok(!result.stdout.includes("AKIAIOSFODNN7EXAMPLE"));
  assert.ok(!result.stderr.includes("AKIAIOSFODNN7EXAMPLE"));

  const { entries, verify } = ledgerAll(repo);
  assert.deepEqual(verify, { ok: true, brokenAtId: null });
  const blocked = entries.find((e) => e.eventType === "prompt_blocked");
  assert.ok(blocked?.payload?.kind === "prompt_blocked");
  if (blocked?.payload?.kind === "prompt_blocked") {
    assert.equal(blocked.payload.promptHash, sha256Hex(prompt));
    assert.ok(blocked.payload.ruleIds.includes("secret.aws-access-key"));
  }
  const dumped = JSON.stringify(entries);
  assert.ok(!dumped.includes("AKIAIOSFODNN7EXAMPLE"));
  assert.ok(!dumped.includes(prompt));
});

test("UserPromptSubmit: 예외 승인 후에는 같은 해시 프롬프트를 통과시킨다", () => {
  const repo = initRepo();
  const prompt = "테스트용 더미 AKIAIOSFODNN7EXAMPLE";
  handleUserPromptSubmit({ cwd: repo, hook_event_name: "UserPromptSubmit", prompt }, repo);
  recordPromptException(repo, sha256Hex(prompt), "테스트 픽스처", "dev@example.com");
  const again = handleUserPromptSubmit({ cwd: repo, hook_event_name: "UserPromptSubmit", prompt }, repo);
  assert.equal(again.stdout, "");
  const { entries } = ledgerAll(repo);
  const last = [...entries].reverse().find((e) => e.eventType === "prompt_checked");
  assert.ok(last?.payload?.kind === "prompt_checked" && last.payload.decision === "exception");
});

test("UserPromptSubmit: warn 모드에서는 차단하지 않고 경고만 남긴다", () => {
  const repo = initRepo();
  const config = structuredClone(DEFAULT_CONFIG);
  config.claudeHooks.mode = "warn";
  saveConfig(join(repo, ".vibe-supervisor", "config.json"), config);
  const result = handleUserPromptSubmit(
    { cwd: repo, hook_event_name: "UserPromptSubmit", prompt: "AKIAIOSFODNN7EXAMPLE" },
    repo
  );
  assert.equal(result.stdout.includes('"decision": "block"'), false);
  const { entries } = ledgerAll(repo);
  assert.ok(entries.some((e) => e.eventType === "prompt_checked" && e.payload?.kind === "prompt_checked" && e.payload.decision === "warn"));
});

test("PreToolUse: .env 읽기, git push --force, rm -rf / 를 차단한다", () => {
  const repo = initRepo();
  const env = handlePreToolUse(
    {
      cwd: repo,
      hook_event_name: "PreToolUse",
      tool_name: "Read",
      tool_input: { file_path: join(repo, ".env") },
    },
    repo
  );
  assert.equal(JSON.parse(env.stdout).hookSpecificOutput.permissionDecision, "deny");

  const force = handlePreToolUse(
    {
      cwd: repo,
      hook_event_name: "PreToolUse",
      tool_name: "Bash",
      tool_input: { command: "git push --force origin main" },
    },
    repo
  );
  assert.equal(JSON.parse(force.stdout).hookSpecificOutput.permissionDecision, "deny");

  const rm = handlePreToolUse(
    {
      cwd: repo,
      hook_event_name: "PreToolUse",
      tool_name: "Bash",
      tool_input: { command: "rm -rf /" },
    },
    repo
  );
  assert.equal(JSON.parse(rm.stdout).hookSpecificOutput.permissionDecision, "deny");

  const { entries, verify } = ledgerAll(repo);
  assert.deepEqual(verify, { ok: true, brokenAtId: null });
  assert.equal(entries.filter((e) => e.eventType === "tool_blocked").length, 3);
  assert.ok(!JSON.stringify(entries).includes("git push --force"));
});

test("PostToolUse: Edit/Write 결과를 경로+해시로 남기고 Stop이 세션 요약을 남긴다", () => {
  const repo = initRepo();
  const file = join(repo, "src.ts");
  writeFileSync(file, "export const n = 1;\n");
  handlePostToolUse(
    {
      cwd: repo,
      session_id: "sess-2",
      hook_event_name: "PostToolUse",
      tool_name: "Write",
      tool_input: { file_path: file, content: "export const n = 1;\n" },
    },
    repo
  );
  handleStop({ cwd: repo, session_id: "sess-2", hook_event_name: "Stop", stop_hook_active: false }, repo);
  const { entries, verify } = ledgerAll(repo);
  assert.deepEqual(verify, { ok: true, brokenAtId: null });
  const edit = entries.find((e) => e.eventType === "ai_edit");
  assert.ok(edit?.payload?.kind === "ai_edit");
  if (edit?.payload?.kind === "ai_edit") {
    assert.equal(edit.payload.path, "src.ts");
    assert.equal(edit.payload.contentHash, sha256Hex("export const n = 1;\n"));
  }
  assert.ok(entries.some((e) => e.eventType === "session_summary"));
});

test("claude-hooks install은 기존 훅을 보존하고 두 번 실행해도 중복되지 않는다", () => {
  const repo = initRepo();
  mkdirSync(join(repo, ".claude"), { recursive: true });
  writeFileSync(
    join(repo, ".claude", "settings.json"),
    JSON.stringify(
      {
        permissions: { allow: ["Bash(npm test)"] },
        hooks: {
          PreToolUse: [{ matcher: "Bash", hooks: [{ type: "command", command: "echo keep-me" }] }],
        },
      },
      null,
      2
    )
  );
  const cli = "/opt/vibe-supervisor/dist/cli/index.js";
  installClaudeHooks(repo, cli);
  installClaudeHooks(repo, cli);
  const settings = loadSettings(repo);
  assert.deepEqual(settings.permissions, { allow: ["Bash(npm test)"] });
  const pre = settings.hooks?.PreToolUse as Array<{ hooks: Array<{ command: string }> }>;
  assert.ok(pre.some((g) => g.hooks.some((h) => h.command === "echo keep-me")));
  const ours = pre.flatMap((g) => g.hooks).filter((h) => h.command.includes("hook pre-tool-use"));
  assert.equal(ours.length, 1);
  assert.deepEqual(installedEvents(settings).sort(), ["PostToolUse", "PreToolUse", "Stop", "UserPromptSubmit"].sort());

  uninstallClaudeHooks(repo);
  const after = loadSettings(repo);
  const preAfter = after.hooks?.PreToolUse as Array<{ hooks: Array<{ command: string }> }>;
  assert.equal(preAfter.length, 1);
  assert.equal(preAfter[0].hooks[0].command, "echo keep-me");
  assert.equal(installedEvents(after).length, 0);
});

test("CLI hook 서브커맨드가 현실적인 stdin JSON을 처리한다", () => {
  const repo = initRepo();
  const out = runCli(
    repo,
    ["hook", "pre-tool-use"],
    JSON.stringify({
      session_id: "abc123",
      cwd: repo,
      hook_event_name: "PreToolUse",
      tool_name: "Bash",
      tool_input: { command: "rm -rf /" },
    })
  );
  assert.equal(JSON.parse(out).hookSpecificOutput.permissionDecision, "deny");
});

test("prepare-commit-msg: AI 편집 해시가 스테이징과 같으면 트레일러를 붙이고 원장 체인이 유지된다", () => {
  const repo = initRepo();
  const file = join(repo, "app.ts");
  writeFileSync(file, "console.log('ai');\n");
  handlePostToolUse(
    {
      cwd: repo,
      hook_event_name: "PostToolUse",
      tool_name: "Write",
      tool_input: { file_path: file, content: "console.log('ai');\n" },
    },
    repo
  );
  git(repo, "add", "app.ts");
  assert.equal(shouldAppendAiTrailer(repo), true);
  assert.match(appendTrailer("feat: ai edit\n"), /AI-Generated: claude-code/);
  assert.equal(appendTrailer("feat\n\nAI-Generated: claude-code\n"), "feat\n\nAI-Generated: claude-code\n");

  const msgFile = join(repo, "COMMIT_MSG");
  writeFileSync(msgFile, "feat: ai edit\n");
  execFileSync(process.execPath, ["--import", TSX, PREPARE, msgFile, "message"], { cwd: repo });
  const message = readFileSync(msgFile, "utf-8");
  assert.match(message, /AI-Generated: claude-code/);

  git(repo, "commit", "-q", "-F", msgFile);
  execFileSync(process.execPath, ["--import", TSX, POST], {
    cwd: repo,
    env: { ...process.env, VS_SKIP_SCAN: "1" },
  });
  const { entries, verify } = ledgerAll(repo);
  assert.deepEqual(verify, { ok: true, brokenAtId: null });
  const generated = [...entries].reverse().find((e) => e.eventType === "generated");
  assert.equal(generated?.originConfidence, "confirmed");
  assert.equal(generated?.aiTool, "claude-code");
});

test("install은 prepare-commit-msg 훅도 설치한다", () => {
  const repo = initRepo();
  runCli(repo, ["install"]);
  const hook = join(repo, ".git", "hooks", "prepare-commit-msg");
  assert.equal(existsSync(hook), true);
  assert.match(readFileSync(hook, "utf-8"), /prepare-commit-msg/);
});
