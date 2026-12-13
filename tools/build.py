#!/usr/bin/env python3
"""Assemble apt-emulation-console.html from src/*.js.

The page stays a single self-contained file. This script replaces everything
between the page's one <script> tag and its closing tag with the files in
src/, joined in name order, so edits happen in src/ and the HTML is rebuilt.

Usage: python3 tools/build.py [--check]
  --check  exit 1 if the HTML is out of date with src/ (for CI), change nothing.
"""
import pathlib, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGE = ROOT / "apt-emulation-console.html"
OPEN, CLOSE = "<script>\n", "\n</script>"

def bundle():
    parts = [p.read_text(encoding="utf-8").rstrip("\n") + "\n" for p in sorted((ROOT / "src").glob("*.js"))]
    if not parts:
        sys.exit("no src/*.js files found")
    return '"use strict";\n' + "\n".join(parts)

def main():
    html = PAGE.read_text(encoding="utf-8")
    a = html.index(OPEN) + len(OPEN)
    b = html.index(CLOSE, a)
    if html.count(OPEN) != 1:
        sys.exit("expected exactly one <script> block in the page")
    new = html[:a] + bundle() + html[b:]
    if "--check" in sys.argv:
        if new != html:
            sys.exit("apt-emulation-console.html is out of date: run python3 tools/build.py")
        print("page is up to date with src/")
        return
    PAGE.write_text(new, encoding="utf-8")
    print(f"wrote {PAGE.name} ({len(new.encode()):,} bytes)")

if __name__ == "__main__":
    main()
