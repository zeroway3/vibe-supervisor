#!/usr/bin/env node
/**
 * prepare-commit-msg: 스테이징된 파일이 Claude Code PostToolUse가 남긴
 * ai_edit 경로+해시와 일치하면 `AI-Generated: claude-code` 트레일러를 붙인다.
 * 이미 트레일러가 있으면 그대로 둔다. 실패해도 커밋을 막지 않는다.
 */
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { sha256Hex } from "../claude/hash.js";
import { loadSession } from "../claude/session.js";

const TRAILER = "AI-Generated: claude-code";

function git(args: string[], cwd: string): string {
  return execFileSync("git", args, { cwd, encoding: "utf-8", stdio: ["ignore", "pipe", "pipe"] }).trim();
}

function stagedHash(repoRoot: string, path: string): string | null {
  try {
    const content = execFileSync("git", ["show", `:${path}`], {
      cwd: repoRoot,
      maxBuffer: 256 * 1024 * 1024,
    });
    return sha256Hex(content);
  } catch {
    return null;
  }
}

export function shouldAppendAiTrailer(repoRoot: string): boolean {
  const session = loadSession(repoRoot);
  if (session.edits.length === 0) return false;
  let staged: string[] = [];
  try {
    staged = git(["diff", "--cached", "--name-only", "--diff-filter=d"], repoRoot).split("\n").filter(Boolean);
  } catch {
    return false;
  }
  const byPath = new Map<string, Set<string>>();
  for (const edit of session.edits) {
    const set = byPath.get(edit.path) ?? new Set<string>();
    set.add(edit.hash);
    byPath.set(edit.path, set);
  }
  for (const path of staged) {
    const hashes = byPath.get(path);
    if (!hashes) continue;
    const hash = stagedHash(repoRoot, path);
    if (hash && hashes.has(hash)) return true;
  }
  return false;
}

export function appendTrailer(message: string): string {
  if (/^AI-Generated:\s*\S+/m.test(message)) return message;
  const trimmed = message.replace(/\s+$/, "");
  if (!trimmed) return `${TRAILER}\n`;
  return `${trimmed}\n\n${TRAILER}\n`;
}

function main() {
  const msgFile = process.argv[2];
  if (!msgFile || !existsSync(msgFile)) return;
  const repoRoot = git(["rev-parse", "--show-toplevel"], process.cwd());
  if (!existsSync(join(repoRoot, ".vibe-supervisor"))) return;
  if (!shouldAppendAiTrailer(repoRoot)) return;
  const current = readFileSync(msgFile, "utf-8");
  const next = appendTrailer(current);
  if (next !== current) writeFileSync(msgFile, next);
}

try {
  main();
} catch (err: any) {
  console.error(`[vibe-supervisor] prepare-commit-msg 훅 오류: ${err.message}`);
}
