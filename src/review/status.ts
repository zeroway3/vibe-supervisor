import type { LedgerEntry, ReviewDecision } from "../ledger/types.js";

export interface UnreviewedAiCommit {
  commitHash: string;
  actor: string;
  aiTool: string | null;
  originConfidence: string;
  generatedAt: string;
  lastDecision: ReviewDecision | null;
}

export interface ReviewStatus {
  aiCommits: number;
  reviewedApproved: number;
  reviewedRejected: number;
  reviewedPending: number;
  unreviewed: UnreviewedAiCommit[];
}

function isAiCommit(entry: LedgerEntry): boolean {
  return entry.eventType === "generated" && entry.originConfidence !== "unknown";
}

/** 커밋별 마지막 검토 결정. 같은 커밋을 여러 번 검토하면 마지막 기록이 유효하다. */
export function lastReviewByCommit(entries: LedgerEntry[]): Map<string, LedgerEntry> {
  const map = new Map<string, LedgerEntry>();
  for (const e of entries) {
    if (e.eventType === "reviewed") map.set(e.commitHash, e);
  }
  return map;
}

/**
 * AI 관여가 확인·추정된 커밋 중, 사람 검토가 아직 `approved`가 아닌 것을 모은다.
 * pending·rejected·미검토를 모두 "아직 확인되지 않음"으로 본다 — 승인만이 검토 완료다.
 */
export function reviewStatus(entries: LedgerEntry[]): ReviewStatus {
  const generated = new Map<string, LedgerEntry>();
  for (const e of entries) {
    if (e.eventType === "generated" && !generated.has(e.commitHash)) generated.set(e.commitHash, e);
  }
  const reviews = lastReviewByCommit(entries);
  const status: ReviewStatus = {
    aiCommits: 0,
    reviewedApproved: 0,
    reviewedRejected: 0,
    reviewedPending: 0,
    unreviewed: [],
  };

  for (const gen of generated.values()) {
    if (!isAiCommit(gen)) continue;
    status.aiCommits++;
    const review = reviews.get(gen.commitHash);
    const decision = review?.payload?.kind === "reviewed" ? review.payload.decision : null;
    if (decision === "approved") {
      status.reviewedApproved++;
      continue;
    }
    if (decision === "rejected") status.reviewedRejected++;
    else if (decision === "pending") status.reviewedPending++;
    status.unreviewed.push({
      commitHash: gen.commitHash,
      actor: gen.actor,
      aiTool: gen.aiTool,
      originConfidence: gen.originConfidence,
      generatedAt: gen.timestamp,
      lastDecision: decision,
    });
  }
  return status;
}
