/**
 * Claude Code 훅용 로컬 가드레일. 네트워크를 쓰지 않고, 매칭된 규칙 ID만 돌려준다.
 * 원문 프롬프트·비밀값·명령 문자열은 호출 측이 원장에 넣지 않는다.
 */

export interface GuardrailHit {
  ruleId: string;
  /** high: 기본 block 모드에서 차단. medium: 경고 성격이지만 기본 모드에서도 차단 대상에 포함. */
  severity: "high" | "medium";
}

const PROMPT_RULES: Array<{ ruleId: string; severity: "high" | "medium"; test: (text: string) => boolean }> = [
  {
    ruleId: "secret.private-key",
    severity: "high",
    test: (t) => /-----BEGIN(?: [A-Z0-9]+)? PRIVATE KEY-----/.test(t),
  },
  {
    ruleId: "secret.aws-access-key",
    severity: "high",
    test: (t) => /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/.test(t),
  },
  {
    ruleId: "secret.github-token",
    severity: "high",
    test: (t) => /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/.test(t) || /\bgithub_pat_[A-Za-z0-9_]{20,}\b/.test(t),
  },
  {
    ruleId: "secret.openai-anthropic-key",
    severity: "high",
    test: (t) => /\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b/.test(t),
  },
  {
    ruleId: "secret.slack-token",
    severity: "high",
    test: (t) => /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/.test(t),
  },
  {
    ruleId: "secret.generic-assignment",
    severity: "high",
    test: (t) =>
      /(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*['"]?[A-Za-z0-9_\-+/=]{16,}/i.test(t),
  },
  {
    ruleId: "pii.kr-rrn",
    severity: "high",
    // 주민등록번호: 생년월일 6자리 + 성별 1~4(또는 외국인 5~8) + 6자리. 하이픈 선택.
    test: (t) => /\b\d{6}-?[1-8]\d{6}\b/.test(t),
  },
  {
    ruleId: "pii.kr-phone",
    severity: "medium",
    test: (t) => /\b01[016789]-?\d{3,4}-?\d{4}\b/.test(t),
  },
  {
    ruleId: "pii.email",
    severity: "medium",
    test: (t) => /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i.test(t),
  },
  {
    ruleId: "marker.confidential",
    severity: "medium",
    test: (t) =>
      /(?:대외비|극비|기밀문서|비밀문서|내부한|내부용|\bCONFIDENTIAL\b|\bTOP SECRET\b|\bINTERNAL ONLY\b)/i.test(t),
  },
];

export function scanPrompt(prompt: string): GuardrailHit[] {
  const hits: GuardrailHit[] = [];
  for (const rule of PROMPT_RULES) {
    if (rule.test(prompt)) hits.push({ ruleId: rule.ruleId, severity: rule.severity });
  }
  return hits;
}

const SENSITIVE_FILE =
  /(?:^|\/)(?:\.env(?:\..+)?|id_rsa|id_ed25519|id_ecdsa|credentials(?:\.json)?|secrets?(?:\.[A-Za-z0-9]+)?|.*\.(?:pem|key|p12|pfx))$/i;

export function isSensitivePath(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, "/");
  const base = normalized.split("/").pop() ?? normalized;
  if (SENSITIVE_FILE.test(normalized) || SENSITIVE_FILE.test(base)) return true;
  if (/(?:^|\/)\.aws\/credentials$/i.test(normalized)) return true;
  if (/(?:^|\/)\.ssh\/(?:id_|.*\.pem)/i.test(normalized)) return true;
  return false;
}

/** 경로가 `/`·`/*`처럼 루트를 가리키는지. `\b`는 `/` 뒤에서 단어 경계가 아니라서 쓰지 않는다. */
function isRootTarget(token: string): boolean {
  return token === "/" || token === "/*" || token === "/." || token === "/.." || /^\/\*$/.test(token);
}

function splitShellSegments(command: string): string[] {
  return command.split(/(?:&&|\|\||[;\n|&])/).map((s) => s.trim()).filter(Boolean);
}

function tokenize(segment: string): string[] {
  return segment.split(/\s+/).filter(Boolean);
}

/** `rm -rf /`처럼 재귀+강제 삭제이며 대상이 루트인 명령. 플래그 순서·결합·sudo를 허용한다. */
export function isRmRfRoot(command: string): boolean {
  for (const segment of splitShellSegments(command)) {
    const tokens = tokenize(segment);
    let i = 0;
    if (tokens[i] === "sudo") i++;
    if (tokens[i] !== "rm") continue;
    i++;
    let recursive = false;
    let force = false;
    const targets: string[] = [];
    for (; i < tokens.length; i++) {
      const t = tokens[i];
      if (t === "--") {
        targets.push(...tokens.slice(i + 1));
        break;
      }
      if (t === "--recursive") {
        recursive = true;
        continue;
      }
      if (t === "--force") {
        force = true;
        continue;
      }
      if (t.startsWith("--")) continue;
      if (t.startsWith("-") && t !== "-") {
        if (/[rR]/.test(t)) recursive = true;
        if (/f/.test(t)) force = true;
        continue;
      }
      targets.push(t.replace(/^['"]|['"]$/g, ""));
    }
    if (recursive && force && targets.some(isRootTarget)) return true;
  }
  return false;
}

export function scanShellCommand(command: string): GuardrailHit[] {
  const hits: GuardrailHit[] = [];
  const normalized = command.replace(/\\\n/g, " ");
  if (isRmRfRoot(normalized)) hits.push({ ruleId: "shell.rm-rf-root", severity: "high" });
  if (/\bgit\s+push\b[\s\S]*?(?:--force\b|(?:^|\s)-f(?:\s|$))/m.test(normalized) && !/--force-with-lease\b/.test(normalized)) {
    hits.push({ ruleId: "shell.git-push-force", severity: "high" });
  }
  if (/\bgit\s+reset\s+--hard\b/.test(normalized)) hits.push({ ruleId: "shell.git-reset-hard", severity: "high" });
  if (/\bgit\s+clean\s+-[a-zA-Z]*f/.test(normalized)) hits.push({ ruleId: "shell.git-clean-force", severity: "high" });
  // 명령이 민감 파일을 읽거나 출력하는 경우
  if (/\b(?:cat|less|more|head|tail|nl|bat|type|Get-Content)\b/.test(normalized)) {
    const pathTokens = tokenize(normalized).filter((t) => !t.startsWith("-"));
    if (pathTokens.some((t) => isSensitivePath(t))) hits.push({ ruleId: "file.sensitive-read", severity: "high" });
  }
  return hits;
}

export function scanToolUse(toolName: string, toolInput: Record<string, unknown> | undefined): GuardrailHit[] {
  const input = toolInput ?? {};
  const hits: GuardrailHit[] = [];
  const filePath = typeof input.file_path === "string" ? input.file_path : typeof input.path === "string" ? input.path : "";

  if ((toolName === "Read" || toolName === "Grep") && filePath && isSensitivePath(filePath)) {
    hits.push({ ruleId: "file.sensitive-read", severity: "high" });
  }
  if ((toolName === "Write" || toolName === "Edit" || toolName === "MultiEdit") && filePath && isSensitivePath(filePath)) {
    hits.push({ ruleId: "file.sensitive-write", severity: "high" });
  }
  if (toolName === "Bash" || toolName === "PowerShell") {
    const command = typeof input.command === "string" ? input.command : "";
    hits.push(...scanShellCommand(command));
  }
  return hits;
}
