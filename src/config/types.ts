export interface VsConfig {
  autoAnchor: {
    enabled: boolean;
    /** 마지막 앵커 이후 이만큼 커밋이 쌓이면 자동 앵커링. */
    everyNCommits: number;
    /** 마지막 앵커 이후 이만큼 시간(시)이 지나면 커밋 수와 무관하게 자동 앵커링. */
    maxAgeHours: number;
    tsaUrl: string;
    /** tsaUrl이 실패하면 차례로 시도할 TSA — 앵커가 한 기관의 가용성에 묶이지 않게 한다. */
    fallbackTsaUrls: string[];
    /** 커밋을 막지 않기 위한 타임아웃(기관당) — 네트워크가 느리거나 끊겨 있으면
     * 이 시간 안에 포기하고 다음 기관, 그다음엔 다음 커밋에서 다시 시도한다. */
    timeoutMs: number;
  };
  approval: {
    /** 켜면 approve가 SSH 서명 없이는 기록하지 않고, verify도 서명 없는 승인을 실패로 본다. */
    requireSignature: boolean;
  };
  claudeHooks: {
    /** block: 고신뢰 비밀·파괴적 명령을 막고, warn: 기록만 하고 통과시킨다. */
    mode: "block" | "warn";
  };
}

export const DEFAULT_CONFIG: VsConfig = {
  autoAnchor: {
    enabled: false,
    everyNCommits: 10,
    maxAgeHours: 24,
    tsaUrl: "https://freetsa.org/tsr",
    fallbackTsaUrls: ["http://timestamp.digicert.com"],
    timeoutMs: 5000,
  },
  approval: {
    requireSignature: false,
  },
  claudeHooks: {
    mode: "block",
  },
};

/** 설정에 적힌 TSA를 시도 순서대로 돌려준다. */
export function tsaChain(config: VsConfig): string[] {
  return [...new Set([config.autoAnchor.tsaUrl, ...(config.autoAnchor.fallbackTsaUrls ?? [])].filter(Boolean))];
}
