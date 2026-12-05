"""Load and serve the static web build under a per-page, hash-based CSP.

At startup the build directory is read into memory from an allowlist of file types.
Requests are answered only from that in-memory map, so nothing else on disk is
reachable and the CSP hashes always match the bytes served.

Next.js static export puts inline <script> blocks in every page (bootstrap and React
Server Component data). Each page's CSP allows exactly those scripts by SHA-256 and
nothing else. The loader refuses builds that would need weaker rules: inline event
handlers, style attributes or <style> blocks, javascript: URLs, external scripts,
<base>, frames, symlinks, SVG, or unknown file types. Next's error pages (which use
inline styles) are not served; unknown paths get the API's JSON 404.

    python -m orbitloom_api.webapp check apps/web/out
"""

from __future__ import annotations

import base64
import hashlib
import os
import sys
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath

from orbitloom_api.security import build_csp

__all__ = ["Asset", "WebBuild", "WebBuildError"]

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".txt": "text/x-component; charset=utf-8",  # React Server Component payloads
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json",
    ".webmanifest": "application/manifest+json",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".woff2": "font/woff2",
}
IMMUTABLE = "public, max-age=31536000, immutable"
NO_STORE = "no-store"
_NOT_SERVED = {"404.html", "_not-found.html"}
_NOT_SERVED_DIRS = {"_not-found"}
_URL_ATTRIBUTES = {"href", "src", "action", "formaction", "xlink:href", "data", "poster"}
_FORBIDDEN_TAGS = {"style": "<style>", "base": "<base>", "iframe": "<iframe>", "frame": "<frame>",
                   "object": "<object>", "embed": "<embed>"}  # fmt: skip


class WebBuildError(Exception):
    pass


@dataclass(frozen=True)
class Asset:
    body: bytes
    content_type: str
    cache_control: str
    csp_script_hashes: tuple[str, ...] | None = None  # set for HTML pages only

    @property
    def csp(self) -> str | None:
        return None if self.csp_script_hashes is None else build_csp(self.csp_script_hashes)


def _sha256_source(script: str) -> str:
    digest = hashlib.sha256(script.encode("utf-8")).digest()
    return "'sha256-" + base64.b64encode(digest).decode() + "'"


class _PageScanner(HTMLParser):
    """Collects inline script sources and rejects anything that would need a weaker CSP."""

    def __init__(self, name: str) -> None:
        super().__init__(convert_charrefs=False)
        self.name = name
        self.hashes: list[str] = []
        self._inline: list[str] | None = None

    def _fail(self, reason: str) -> None:
        raise WebBuildError(f"{self.name}: {reason} not allowed")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _FORBIDDEN_TAGS:
            self._fail(_FORBIDDEN_TAGS[tag])
        for attr, value in attrs:
            if attr.startswith("on"):
                self._fail("inline event handler")
            if attr == "style":
                self._fail("style attribute")
            if attr in _URL_ATTRIBUTES and value is not None:
                compact = "".join(ch for ch in value if ch > " ").lower()
                if compact.startswith("javascript:"):
                    self._fail("javascript: URL")
        if tag == "script":
            src = dict(attrs).get("src")
            if src is not None:
                if not src.startswith("/") or src.startswith("//"):
                    self._fail("external script")
            else:
                self._inline = []

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag == "script":
            self.handle_endtag(tag)

    def handle_data(self, data: str) -> None:
        if self._inline is not None:
            self._inline.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._inline is not None:
            self.hashes.append(_sha256_source("".join(self._inline)))
            self._inline = None


def _url_for(rel: PurePosixPath) -> str:
    if rel.suffix == ".html":
        stem = rel.with_suffix("")
        if stem.name == "index":
            stem = stem.parent
        return "/" if str(stem) == "." else "/" + str(stem)
    return "/" + str(rel)


class WebBuild:
    MAX_TOTAL_BYTES = 50 * 1024 * 1024
    MAX_FILES = 5000

    def __init__(self, assets: dict[str, Asset]) -> None:
        self._assets = assets

    def lookup(self, path: str) -> Asset | None:
        return self._assets.get(path)

    @property
    def paths(self) -> list[str]:
        return sorted(self._assets)

    @classmethod
    def load(cls, root: str | Path) -> WebBuild:
        root = Path(root)
        if not root.is_dir():
            raise WebBuildError(f"{root} is not a directory")
        assets: dict[str, Asset] = {}
        total = 0
        count = 0
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            here = Path(dirpath)
            for d in list(dirnames):
                if (here / d).is_symlink():
                    raise WebBuildError(f"{(here / d).relative_to(root)}: symlink not allowed")
            dirnames[:] = sorted(
                d for d in dirnames if not (here == root and d in _NOT_SERVED_DIRS)
            )
            for filename in sorted(filenames):
                path = here / filename
                rel = PurePosixPath(path.relative_to(root).as_posix())
                if path.is_symlink():
                    raise WebBuildError(f"{rel}: symlink not allowed")
                if str(rel) in _NOT_SERVED:
                    continue
                content_type = CONTENT_TYPES.get(rel.suffix)
                if content_type is None:
                    raise WebBuildError(f"{rel}: file type not allowed")
                count += 1
                body = path.read_bytes()
                total += len(body)
                if total > cls.MAX_TOTAL_BYTES or count > cls.MAX_FILES:
                    raise WebBuildError("build is too large")
                url = _url_for(rel)
                if url in assets:
                    raise WebBuildError(f"{rel}: two files map to {url}")
                hashes = None
                if rel.suffix == ".html":
                    try:
                        text = body.decode("utf-8")
                    except UnicodeDecodeError as exc:
                        raise WebBuildError(f"{rel}: not UTF-8") from exc
                    if "\r" in text:
                        raise WebBuildError(f"{rel}: carriage return not allowed")
                    scanner = _PageScanner(str(rel))
                    scanner.feed(text)
                    scanner.close()
                    hashes = tuple(scanner.hashes)
                cache = IMMUTABLE if rel.parts[:2] == ("_next", "static") else NO_STORE
                assets[url] = Asset(body, content_type, cache, hashes)
        return cls(assets)


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] != "check":
        print("usage: python -m orbitloom_api.webapp check BUILD_DIR", file=sys.stderr)
        return 2
    try:
        build = WebBuild.load(argv[1])
    except WebBuildError as exc:
        print(f"web build rejected: {exc}", file=sys.stderr)
        return 1
    for path in build.paths:
        asset = build.lookup(path)
        if asset is not None and asset.csp_script_hashes is not None:
            print(f"{path}: {len(asset.csp_script_hashes)} inline script(s) allowed by hash")
    print(f"ok: {len(build.paths)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
