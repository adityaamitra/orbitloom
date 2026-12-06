import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { findUnsafePatterns } from "./source-policy";

const ROOTS = ["app", "components", "lib"];

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return sources(path);
    return /\.(ts|tsx)$/.test(name) ? [path] : [];
  });
}

describe("source policy (CLAUDE.md rule 9: no raw HTML, strict CSP)", () => {
  it("detects each forbidden pattern", () => {
    for (const sample of [
      "<div dangerouslySetInnerHTML={{ __html: x }} />",
      "el.innerHTML = x",
      "el.outerHTML = x",
      "el.insertAdjacentHTML('beforeend', x)",
      "document.write(x)",
      "eval(x)",
      "new Function('return 1')",
      "<p style={{ color: 'red' }} />",
      'href="javascript:void(0)"',
      "setTimeout('alert(1)', 1)",
    ]) {
      expect(findUnsafePatterns(sample), sample).not.toEqual([]);
    }
  });

  it("finds none in the app's source", () => {
    const offenders = ROOTS.flatMap(sources).flatMap((path) =>
      findUnsafePatterns(readFileSync(path, "utf8")).map((p) => `${path}: ${p}`),
    );
    expect(offenders).toEqual([]);
  });
});
