/** Patterns that would need raw HTML, eval or inline styles. Used by source-policy.test.ts. */
const PATTERNS: [string, RegExp][] = [
  ["dangerouslySetInnerHTML", /dangerouslySetInnerHTML/],
  ["innerHTML", /\.innerHTML\b/],
  ["outerHTML", /\.outerHTML\b/],
  ["insertAdjacentHTML", /insertAdjacentHTML/],
  ["document.write", /document\.write/],
  ["eval", /\beval\s*\(/],
  ["new Function", /new\s+Function\s*\(/],
  ["inline style prop", /\bstyle\s*=\s*\{/],
  // eslint-disable-next-line no-script-url -- this is the detector for the pattern, not a use
  ["javascript: URL", /javascript:/i],
  ["string timer", /set(Timeout|Interval)\s*\(\s*['"`]/],
];

export function findUnsafePatterns(source: string): string[] {
  return PATTERNS.filter(([, re]) => re.test(source)).map(([name]) => name);
}
