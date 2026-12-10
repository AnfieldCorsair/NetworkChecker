#!/usr/bin/env python3
"""Inline all screenshots into presentation.html as base64 data URIs.

Usage: python3 presentation-assets/build.py
Reads  presentation-assets/template.html
Writes presentation.html  (fully self-contained, no external files)
"""
import base64
import mimetypes
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TPL = ROOT / "presentation-assets" / "template.html"
OUT = ROOT / "presentation.html"

MIME = {
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
}


def data_uri(rel: str) -> str:
    path = ROOT / rel
    if not path.exists():
        sys.exit(f"missing asset: {rel}")
    mime = MIME.get(path.suffix.lower()) or mimetypes.guess_type(str(path))[0]
    payload = base64.b64encode(path.read_bytes()).decode("ascii")
    return f"data:{mime};base64,{payload}"


def main() -> None:
    html = TPL.read_text(encoding="utf-8")
    used = []

    def sub(m: re.Match) -> str:
        rel = m.group(1).strip()
        used.append(rel)
        return data_uri(rel)

    html = re.sub(r"\{\{IMG:([^}]+)\}\}", sub, html)
    if "{{" in html:
        sys.exit("unresolved placeholder left in template")
    OUT.write_text(html, encoding="utf-8")
    print(f"wrote {OUT} — {len(html)/1024/1024:.2f} MB, {len(used)} images inlined")
    for u in dict.fromkeys(used):
        print("  ", u)


if __name__ == "__main__":
    main()
