import type { LedgerEntry } from "../ledger/types.js";
import { lastReviewByCommit, reviewStatus } from "./status.js";

export interface ReviewLogRow {
  commitHash: string;
  generatedAt: string;
  actor: string;
  originConfidence: string;
  aiTool: string;
  reviewDecision: string;
  reviewer: string;
  reviewedAt: string;
  note: string;
}

function csvCell(value: string): string {
  if (/[",\n\r]/.test(value)) return `"${value.replace(/"/g, '""')}"`;
  return value;
}

function mdCell(value: string): string {
  return value.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

export function reviewLogRows(entries: LedgerEntry[]): ReviewLogRow[] {
  const reviews = lastReviewByCommit(entries);
  const rows: ReviewLogRow[] = [];
  const seen = new Set<string>();
  for (const e of entries) {
    if (e.eventType !== "generated" || seen.has(e.commitHash)) continue;
    seen.add(e.commitHash);
    const review = reviews.get(e.commitHash);
    const payload = review?.payload?.kind === "reviewed" ? review.payload : null;
    rows.push({
      commitHash: e.commitHash,
      generatedAt: e.timestamp,
      actor: e.actor,
      originConfidence: e.originConfidence,
      aiTool: e.aiTool ?? "",
      reviewDecision: payload?.decision ?? (e.originConfidence === "unknown" ? "n/a" : "unreviewed"),
      reviewer: payload?.reviewer ?? "",
      reviewedAt: payload?.reviewedAt ?? "",
      note: payload?.note ?? "",
    });
  }
  return rows;
}

export function renderReviewLogMarkdown(entries: LedgerEntry[], repoName: string): string {
  const rows = reviewLogRows(entries);
  const status = reviewStatus(entries);
  const header =
    "| 커밋 | 기록 시각 | 작성자 | 출처 | 도구 | 검토 결정 | 검토자 | 검토 시각 | 사유 |\n" +
    "|---|---|---|---|---|---|---|---|---|";
  const body = rows
    .map(
      (r) =>
        `| \`${r.commitHash.slice(0, 8)}\` | ${mdCell(r.generatedAt)} | ${mdCell(r.actor)} | ${mdCell(r.originConfidence)} | ` +
        `${mdCell(r.aiTool || "-")} | ${mdCell(r.reviewDecision)} | ${mdCell(r.reviewer || "-")} | ` +
        `${mdCell(r.reviewedAt || "-")} | ${mdCell(r.note || "-")} |`
    )
    .join("\n");
  return (
    `# 검토 기록 — ${repoName}\n\n` +
    `- AI 관여 커밋: ${status.aiCommits}건\n` +
    `- 검토 승인: ${status.reviewedApproved}건\n` +
    `- 미검토·보류·반려: ${status.unreviewed.length}건\n\n` +
    (rows.length === 0 ? "_기록된 커밋이 없습니다._\n" : `${header}\n${body}\n`)
  );
}

export function renderReviewLogCsv(entries: LedgerEntry[]): string {
  const rows = reviewLogRows(entries);
  const header = [
    "commitHash",
    "generatedAt",
    "actor",
    "originConfidence",
    "aiTool",
    "reviewDecision",
    "reviewer",
    "reviewedAt",
    "note",
  ];
  const lines = [header.join(",")];
  for (const r of rows) {
    lines.push(
      [
        r.commitHash,
        r.generatedAt,
        r.actor,
        r.originConfidence,
        r.aiTool,
        r.reviewDecision,
        r.reviewer,
        r.reviewedAt,
        r.note,
      ]
        .map(csvCell)
        .join(",")
    );
  }
  return lines.join("\n") + "\n";
}
