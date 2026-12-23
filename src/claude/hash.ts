import { createHash } from "node:crypto";

export function sha256Hex(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

export function hashSessionId(sessionId: string | undefined | null): string | null {
  if (!sessionId) return null;
  return sha256Hex(sessionId);
}
