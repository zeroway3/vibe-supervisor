import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

export const HOOK_EVENTS = ["UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop"] as const;
export type ClaudeHookEvent = (typeof HOOK_EVENTS)[number];

const EVENT_COMMAND: Record<ClaudeHookEvent, string> = {
  UserPromptSubmit: "user-prompt-submit",
  PreToolUse: "pre-tool-use",
  PostToolUse: "post-tool-use",
  Stop: "stop",
};

const MATCHER: Partial<Record<ClaudeHookEvent, string>> = {
  PreToolUse: "Read|Bash|PowerShell|Grep|Edit|Write|MultiEdit",
  PostToolUse: "Edit|Write|MultiEdit",
};

export interface ClaudeSettings {
  hooks?: Record<string, unknown>;
  [key: string]: unknown;
}

interface HookHandler {
  type?: string;
  command?: string;
  [key: string]: unknown;
}

interface MatcherGroup {
  matcher?: string;
  hooks?: HookHandler[];
  [key: string]: unknown;
}

export function settingsPath(repoRoot: string): string {
  return join(repoRoot, ".claude", "settings.json");
}

export function hookCommand(cliJsPath: string, event: ClaudeHookEvent): string {
  const script = cliJsPath.replace(/\\/g, "/");
  return `node "${script}" hook ${EVENT_COMMAND[event]}`;
}

export function isOurHandler(handler: HookHandler, cliJsPath?: string): boolean {
  const cmd = handler.command ?? "";
  if (!/\bhook (?:user-prompt-submit|pre-tool-use|post-tool-use|stop)\b/.test(cmd)) return false;
  if (cliJsPath && cmd.includes(cliJsPath.replace(/\\/g, "/"))) return true;
  return /vibe-supervisor/.test(cmd) || /cli\/index\.js/.test(cmd);
}

function readSettings(path: string): ClaudeSettings {
  if (!existsSync(path)) return {};
  const raw = readFileSync(path, "utf-8").trim();
  if (!raw) return {};
  const parsed = JSON.parse(raw) as unknown;
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(".claude/settings.json 최상위는 객체여야 합니다.");
  }
  return parsed as ClaudeSettings;
}

function asGroups(value: unknown): MatcherGroup[] {
  return Array.isArray(value) ? (value as MatcherGroup[]) : [];
}

export function mergeClaudeHooks(existing: ClaudeSettings, cliJsPath: string): ClaudeSettings {
  const next: ClaudeSettings = { ...existing };
  const hooks: Record<string, unknown> = { ...(existing.hooks ?? {}) };

  for (const event of HOOK_EVENTS) {
    const command = hookCommand(cliJsPath, event);
    const groups: Array<MatcherGroup & { hooks: HookHandler[] }> = asGroups(hooks[event]).map((g) => ({
      ...g,
      hooks: Array.isArray(g.hooks) ? [...g.hooks] : [],
    }));
    const already = groups.some((g) => (g.hooks ?? []).some((h) => isOurHandler(h)));
    if (!already) {
      // 같은 이벤트의 기존 그룹은 그대로 두고, 우리 핸들러만 별도 그룹으로 추가한다.
      const group: MatcherGroup & { hooks: HookHandler[] } = { hooks: [{ type: "command", command }] };
      if (MATCHER[event]) group.matcher = MATCHER[event];
      groups.push(group);
    } else {
      // 명령 경로가 바뀌었으면 우리 핸들러만 갱신한다.
      for (const g of groups) {
        g.hooks = (g.hooks ?? []).map((h) => (isOurHandler(h) ? { ...h, type: "command", command } : h));
      }
    }
    hooks[event] = groups;
  }

  next.hooks = hooks;
  return next;
}

export function removeClaudeHooks(existing: ClaudeSettings): ClaudeSettings {
  const next: ClaudeSettings = { ...existing };
  if (!existing.hooks || typeof existing.hooks !== "object") return next;
  const hooks: Record<string, unknown> = { ...existing.hooks };

  for (const event of HOOK_EVENTS) {
    const groups = asGroups(hooks[event])
      .map((g) => ({
        ...g,
        hooks: (g.hooks ?? []).filter((h) => !isOurHandler(h)),
      }))
      .filter((g) => (g.hooks ?? []).length > 0);
    if (groups.length === 0) delete hooks[event];
    else hooks[event] = groups;
  }

  if (Object.keys(hooks).length === 0) delete next.hooks;
  else next.hooks = hooks;
  return next;
}

export function installedEvents(settings: ClaudeSettings): ClaudeHookEvent[] {
  const hooks = settings.hooks ?? {};
  return HOOK_EVENTS.filter((event) =>
    asGroups(hooks[event]).some((g) => (g.hooks ?? []).some((h) => isOurHandler(h)))
  );
}

export function writeSettings(path: string, settings: ClaudeSettings): void {
  const dir = dirname(path);
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
  writeFileSync(path, JSON.stringify(settings, null, 2) + "\n");
}

export function loadSettings(repoRoot: string): ClaudeSettings {
  return readSettings(settingsPath(repoRoot));
}

export function installClaudeHooks(repoRoot: string, cliJsPath: string): { path: string; settings: ClaudeSettings } {
  const path = settingsPath(repoRoot);
  const merged = mergeClaudeHooks(loadSettings(repoRoot), cliJsPath);
  writeSettings(path, merged);
  return { path, settings: merged };
}

export function uninstallClaudeHooks(repoRoot: string): { path: string; settings: ClaudeSettings } {
  const path = settingsPath(repoRoot);
  if (!existsSync(path)) return { path, settings: {} };
  const next = removeClaudeHooks(loadSettings(repoRoot));
  writeSettings(path, next);
  return { path, settings: next };
}
