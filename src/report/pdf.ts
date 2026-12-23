import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

/**
 * 인쇄용 HTML 리포트를 PDF로 바꾼다. 별도 PDF 라이브러리를 넣지 않고, PC에 이미 있는
 * Chromium 계열 브라우저(Edge·Chrome)의 헤드리스 인쇄를 쓴다 — Windows에는 Edge가
 * 기본 설치돼 있어 추가 설치가 필요 없다. 브라우저 위치는 VS_BROWSER로 지정할 수 있다.
 *
 * HTML의 인쇄 CSS(@page A4, 가로 페이지, 툴바 숨김)를 그대로 쓰므로, 브라우저에서
 * "인쇄 → PDF로 저장"한 결과와 같다.
 */

const CANDIDATES: Record<string, string[]> = {
  win32: [
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
  ],
  darwin: [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
  ],
  linux: ["/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/microsoft-edge"],
};

export function findBrowser(): string | null {
  const env = process.env.VS_BROWSER;
  if (env) return existsSync(env) ? env : null;
  for (const p of CANDIDATES[process.platform] ?? CANDIDATES.linux) if (existsSync(p)) return p;
  return null;
}

export function htmlToPdf(html: string, outputPath: string): void {
  const browser = findBrowser();
  if (!browser) {
    throw new Error(
      "PDF로 변환할 브라우저(Edge/Chrome)를 찾지 못했습니다 — VS_BROWSER=<브라우저 실행 파일 경로>로 지정하거나, " +
        "-o report.html로 만든 뒤 브라우저에서 '인쇄 → PDF로 저장'하세요."
    );
  }
  const dir = mkdtempSync(join(tmpdir(), "vs-pdf-"));
  const out = resolve(outputPath);
  try {
    const htmlPath = join(dir, "report.html");
    writeFileSync(htmlPath, html);
    if (existsSync(out)) rmSync(out);
    const args = [
      "--headless=new",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      // 사용자의 브라우저 프로필·실행 중인 창과 섞이지 않게 임시 프로필을 쓴다.
      `--user-data-dir=${join(dir, "profile")}`,
      "--no-pdf-header-footer",
      `--print-to-pdf=${out}`,
      pathToFileURL(htmlPath).href,
    ];
    // 컨테이너·CI의 Chrome은 sandbox 없이 띄워야 멈추지 않는다.
    if (process.platform === "linux") args.unshift("--no-sandbox", "--disable-dev-shm-usage");
    execFileSync(browser, args, { stdio: "ignore", timeout: 60_000 });
    if (!existsSync(out) || statSync(out).size === 0) {
      throw new Error(`브라우저(${browser})가 PDF를 만들지 못했습니다.`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
