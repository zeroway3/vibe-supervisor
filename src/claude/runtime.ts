import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { isAbsolute, join, relative, resolve } from "node:path";
import { Ledger } from "../ledger/db.js";
import { loadConfig } from "../config/store.js";
import type { LedgerEntryInput, OriginConfidence } from "../ledger/types.js";
import { hashSessionId, sha256Hex } from "./hash.js";
import { scanPrompt, scanToolUse, type GuardrailHit } from "./guardrail.js";
import { loadSession, recordEdit, saveSession } from "./session.js";

export interface HookInput {
  session_id?: string;
  transcript_path?: string;
  cwd?: string;
  hook_event_name?: string;
  prompt?: string;
  tool_name?: string;
  tool_input?: Record<string, unknown>;
  tool_response?: unknown;
  stop_hook_active?: boolean;
}

export interface HookResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

function git(args: string[], cwd: string): string {
  return execFileSync("git", args, { cwd, encoding: "utf-8", stdio: ["ignore", "pipe", "pipe"] }).trim();
}

export function resolveRepoRoot(cwd: string): string | null {
  try {
    return git(["rev-parse", "--show-toplevel"], cwd);
  } catch {
    return null;
  }
}

function actorOf(repoRoot: string): string {
  try {
    return git(["config", "user.email"], repoRoot) || "unknown";
  } catch {
    return "unknown";
  }
}

function headOrZero(repoRoot: string): string {
  try {
    return git(["rev-parse", "HEAD"], repoRoot);
  } catch {
    return "0".repeat(40);
  }
}

function vsDir(repoRoot: string): string {
  return join(repoRoot, ".vibe-supervisor");
}

function appendLedger(repoRoot: string, input: LedgerEntryInput): void {
  const ledger = new Ledger(join(vsDir(repoRoot), "ledger.db"));
  try {
    ledger.append(input);
  } finally {
    ledger.close();
  }
}

function approvedPromptHashes(repoRoot: string): Set<string> {
  const path = join(vsDir(repoRoot), "ledger.db");
  if (!existsSync(path)) return new Set();
  const ledger = new Ledger(path);
  try {
    const hashes = new Set<string>();
    for (const e of ledger.all()) {
      if (e.payload?.kind === "prompt_exception") hashes.add(e.payload.promptHash);
    }
    return hashes;
  } finally {
    ledger.close();
  }
}

function modeOf(repoRoot: string): "block" | "warn" {
  return loadConfig(join(vsDir(repoRoot), "config.json")).claudeHooks.mode;
}

function ruleIds(hits: GuardrailHit[]): string[] {
  return hits.map((h) => h.ruleId);
}

function highConfidence(hits: GuardrailHit[]): boolean {
  return hits.some((h) => h.severity === "high");
}

function toRelative(repoRoot: string, filePath: string): string {
  const normalized = filePath.replace(/\\/g, "/");
  const abs = isAbsolute(filePath) ? filePath : resolve(repoRoot, filePath);
  const rel = relative(repoRoot, abs).replace(/\\/g, "/");
  if (!rel.startsWith("..")) return rel;
  return normalized;
}

function hashFileOrContent(filePath: string, fallback?: string): string | null {
  try {
    if (existsSync(filePath)) return sha256Hex(readFileSync(filePath));
  } catch {
    // fall through
  }
  if (typeof fallback === "string") return sha256Hex(fallback);
  return null;
}

function bump(repoRoot: string, field: "promptChecked" | "promptBlocked" | "toolBlocked"): void {
  const state = loadSession(repoRoot);
  state[field]++;
  saveSession(repoRoot, state);
}

export function handleUserPromptSubmit(input: HookInput, cwd: string): HookResult {
  const repoRoot = resolveRepoRoot(input.cwd || cwd);
  const prompt = typeof input.prompt === "string" ? input.prompt : "";
  const promptHash = sha256Hex(prompt);
  const hits = scanPrompt(prompt);
  const sessionIdHash = hashSessionId(input.session_id);

  if (!repoRoot) {
    if (hits.length === 0) return { exitCode: 0, stdout: "", stderr: "" };
    return blockPrompt(hits, promptHash, "block");
  }

  const mode = modeOf(repoRoot);
  const exceptions = approvedPromptHashes(repoRoot);
  const actor = actorOf(repoRoot);
  const commitHash = headOrZero(repoRoot);

  if (hits.length === 0) {
    appendLedger(repoRoot, {
      eventType: "prompt_checked",
      commitHash,
      actor,
      aiTool: "claude-code",
      originConfidence: "estimated",
      fileHashes: [],
      payload: { kind: "prompt_checked", promptHash, ruleIds: [], decision: "allow", sessionIdHash },
    });
    bump(repoRoot, "promptChecked");
    return { exitCode: 0, stdout: "", stderr: "" };
  }

  if (exceptions.has(promptHash)) {
    appendLedger(repoRoot, {
      eventType: "prompt_checked",
      commitHash,
      actor,
      aiTool: "claude-code",
      originConfidence: "estimated",
      fileHashes: [],
      payload: {
        kind: "prompt_checked",
        promptHash,
        ruleIds: ruleIds(hits),
        decision: "exception",
        sessionIdHash,
      },
    });
    bump(repoRoot, "promptChecked");
    return { exitCode: 0, stdout: "", stderr: "" };
  }

  const shouldBlock = mode === "block" && highConfidence(hits);
  if (shouldBlock) {
    appendLedger(repoRoot, {
      eventType: "prompt_blocked",
      commitHash,
      actor,
      aiTool: "claude-code",
      originConfidence: "estimated",
      fileHashes: [],
      payload: {
        kind: "prompt_blocked",
        promptHash,
        ruleIds: ruleIds(hits),
        decision: "block",
        sessionIdHash,
      },
    });
    bump(repoRoot, "promptBlocked");
    return blockPrompt(hits, promptHash, "block");
  }

  appendLedger(repoRoot, {
    eventType: "prompt_checked",
    commitHash,
    actor,
    aiTool: "claude-code",
    originConfidence: "estimated",
    fileHashes: [],
    payload: {
      kind: "prompt_checked",
      promptHash,
      ruleIds: ruleIds(hits),
      decision: "warn",
      sessionIdHash,
    },
  });
  bump(repoRoot, "promptChecked");
  const warning =
    `[vibe-supervisor] 프롬프트에서 민감 패턴이 감지되었습니다 (규칙: ${ruleIds(hits).join(", ")}). ` +
    `원장에는 해시만 남깁니다.`;
  return {
    exitCode: 0,
    stdout: JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "UserPromptSubmit",
        additionalContext: warning,
      },
    }),
    stderr: warning + "\n",
  };
}

function blockPrompt(hits: GuardrailHit[], promptHash: string, _mode: "block"): HookResult {
  const reason =
    `[vibe-supervisor] 민감 정보가 포함된 프롬프트를 차단했습니다 (규칙: ${ruleIds(hits).join(", ")}). ` +
    `원장에는 해시만 기록됩니다. 예외가 필요하면: vibe-supervisor prompt-exception ${promptHash} --note "사유"`;
  return {
    exitCode: 0,
    stdout: JSON.stringify({
      decision: "block",
      reason,
      hookSpecificOutput: {
        hookEventName: "UserPromptSubmit",
        suppressOriginalPrompt: true,
      },
    }),
    stderr: reason + "\n",
  };
}

export function handlePreToolUse(input: HookInput, cwd: string): HookResult {
  const repoRoot = resolveRepoRoot(input.cwd || cwd);
  const toolName = input.tool_name ?? "";
  const toolInput = input.tool_input ?? {};
  const hits = scanToolUse(toolName, toolInput);
  if (hits.length === 0) return { exitCode: 0, stdout: "", stderr: "" };

  const target =
    typeof toolInput.command === "string"
      ? toolInput.command
      : typeof toolInput.file_path === "string"
        ? toolInput.file_path
        : typeof toolInput.path === "string"
          ? toolInput.path
          : toolName;
  const targetHash = sha256Hex(target);
  const sessionIdHash = hashSessionId(input.session_id);
  const mode = repoRoot ? modeOf(repoRoot) : "block";
  const shouldBlock = mode === "block" && highConfidence(hits);

  if (repoRoot) {
    appendLedger(repoRoot, {
      eventType: "tool_blocked",
      commitHash: headOrZero(repoRoot),
      actor: actorOf(repoRoot),
      aiTool: "claude-code",
      originConfidence: "estimated",
      fileHashes: [],
      payload: {
        kind: "tool_blocked",
        toolName,
        ruleIds: ruleIds(hits),
        targetHash,
        decision: shouldBlock ? "block" : "warn",
        sessionIdHash,
      },
    });
    bump(repoRoot, "toolBlocked");
  }

  const reason =
    `[vibe-supervisor] ${toolName} 호출을 ${shouldBlock ? "차단" : "경고"}했습니다 ` +
    `(규칙: ${ruleIds(hits).join(", ")}).`;

  if (!shouldBlock) {
    return { exitCode: 0, stdout: "", stderr: reason + "\n" };
  }

  return {
    exitCode: 0,
    stdout: JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: reason,
      },
    }),
    stderr: reason + "\n",
  };
}

const EDIT_TOOLS = new Set(["Edit", "Write", "MultiEdit"]);

export function handlePostToolUse(input: HookInput, cwd: string): HookResult {
  const toolName = input.tool_name ?? "";
  if (!EDIT_TOOLS.has(toolName)) return { exitCode: 0, stdout: "", stderr: "" };

  const repoRoot = resolveRepoRoot(input.cwd || cwd);
  if (!repoRoot) return { exitCode: 0, stdout: "", stderr: "" };

  const toolInput = input.tool_input ?? {};
  const paths: string[] = [];
  if (typeof toolInput.file_path === "string") paths.push(toolInput.file_path);
  if (Array.isArray(toolInput.edits)) {
    for (const edit of toolInput.edits) {
      if (edit && typeof edit === "object" && typeof (edit as { file_path?: unknown }).file_path === "string") {
        paths.push((edit as { file_path: string }).file_path);
      }
    }
  }

  const sessionIdHash = hashSessionId(input.session_id);
  const fallback = typeof toolInput.content === "string" ? toolInput.content : undefined;
  const seen = new Set<string>();

  for (const rawPath of paths) {
    const abs = isAbsolute(rawPath) ? rawPath : resolve(repoRoot, rawPath);
    const rel = toRelative(repoRoot, abs);
    if (seen.has(rel)) continue;
    seen.add(rel);
    const contentHash = hashFileOrContent(abs, fallback);
    if (!contentHash) continue;
    appendLedger(repoRoot, {
      eventType: "ai_edit",
      commitHash: headOrZero(repoRoot),
      actor: actorOf(repoRoot),
      aiTool: "claude-code",
      originConfidence: "confirmed" satisfies OriginConfidence,
      fileHashes: [{ path: rel, hash: contentHash }],
      payload: { kind: "ai_edit", path: rel, contentHash, toolName, sessionIdHash },
    });
    recordEdit(repoRoot, { path: rel, hash: contentHash, toolName, at: new Date().toISOString() });
  }

  return { exitCode: 0, stdout: "", stderr: "" };
}

export function handleStop(input: HookInput, cwd: string): HookResult {
  const repoRoot = resolveRepoRoot(input.cwd || cwd);
  if (!repoRoot) return { exitCode: 0, stdout: "", stderr: "" };
  const state = loadSession(repoRoot);
  appendLedger(repoRoot, {
    eventType: "session_summary",
    commitHash: headOrZero(repoRoot),
    actor: actorOf(repoRoot),
    aiTool: "claude-code",
    originConfidence: "estimated",
    fileHashes: [],
    payload: {
      kind: "session_summary",
      sessionIdHash: hashSessionId(input.session_id),
      promptChecked: state.promptChecked,
      promptBlocked: state.promptBlocked,
      toolBlocked: state.toolBlocked,
      aiEdits: state.aiEdits,
    },
  });
  saveSession(repoRoot, {
    ...state,
    promptChecked: 0,
    promptBlocked: 0,
    toolBlocked: 0,
    aiEdits: 0,
  });
  return { exitCode: 0, stdout: "", stderr: "" };
}

export async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  return Buffer.concat(chunks).toString("utf-8");
}

export function parseHookInput(raw: string): HookInput {
  if (!raw.trim()) return {};
  return JSON.parse(raw) as HookInput;
}

export function recordPromptException(repoRoot: string, promptHash: string, note: string, actor: string): void {
  if (!/^[0-9a-f]{64}$/i.test(promptHash)) {
    throw new Error("promptHash는 SHA-256 hex(64자)여야 합니다.");
  }
  const trimmed = note.trim();
  if (!trimmed) throw new Error("예외 사유(--note)가 필요합니다.");
  appendLedger(repoRoot, {
    eventType: "prompt_exception",
    commitHash: headOrZero(repoRoot),
    actor,
    aiTool: "claude-code",
    originConfidence: "confirmed",
    fileHashes: [],
    payload: { kind: "prompt_exception", promptHash: promptHash.toLowerCase(), note: trimmed },
  });
}
