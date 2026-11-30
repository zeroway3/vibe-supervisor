export function View({ html }: { html: string }) {
  // ruleid: ko-baseline.dom-xss-sink
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
