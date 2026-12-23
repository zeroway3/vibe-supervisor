import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

export interface SessionEdit {
  path: string;
  hash: string;
  toolName: string;
  at: string;
}

export interface SessionState {
  edits: SessionEdit[];
  promptChecked: number;
  promptBlocked: number;
  toolBlocked: number;
  aiEdits: number;
}

const EMPTY: SessionState = {
  edits: [],
  promptChecked: 0,
  promptBlocked: 0,
  toolBlocked: 0,
  aiEdits: 0,
};

export function sessionPath(repoRoot: string): string {
  return join(repoRoot, ".vibe-supervisor", "claude-session.json");
}

export function loadSession(repoRoot: string): SessionState {
  const path = sessionPath(repoRoot);
  if (!existsSync(path)) return structuredClone(EMPTY);
  try {
    const raw = JSON.parse(readFileSync(path, "utf-8")) as Partial<SessionState>;
    return {
      edits: Array.isArray(raw.edits) ? raw.edits : [],
      promptChecked: raw.promptChecked ?? 0,
      promptBlocked: raw.promptBlocked ?? 0,
      toolBlocked: raw.toolBlocked ?? 0,
      aiEdits: raw.aiEdits ?? 0,
    };
  } catch {
    return structuredClone(EMPTY);
  }
}

export function saveSession(repoRoot: string, state: SessionState): void {
  const path = sessionPath(repoRoot);
  const dir = dirname(path);
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
  writeFileSync(path, JSON.stringify(state, null, 2));
}

export function recordEdit(repoRoot: string, edit: SessionEdit): SessionState {
  const state = loadSession(repoRoot);
  state.edits.push(edit);
  state.aiEdits++;
  saveSession(repoRoot, state);
  return state;
}
