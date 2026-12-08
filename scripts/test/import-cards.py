#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""The source cards of the Import page grow with their text.

    python3 scripts/test/import-cards.py

Loads the Import form of crates/varsto-cli/ui/index.html with app.css in
Chromium (no service needed), at phone, narrow-phone and desktop widths and
in both colour schemes, and checks that every card holds its icon, title and
description, that no card overlaps another, and that the "2. Details"
heading lies below the last card. Needs `pip install playwright` and
`playwright install chromium` (CHROMIUM=/path/to/chromium uses another
build). Exits non-zero on failure.
"""
import os
import pathlib
import re
import sys
import tempfile

from playwright.sync_api import sync_playwright

UI = pathlib.Path(__file__).resolve().parents[2] / "crates" / "varsto-cli" / "ui"

CHECK = """() => {
  const r = (e) => e.getBoundingClientRect();
  const cards = [...document.querySelectorAll('button.ij-source')];
  const out = [];
  cards.forEach((c, i) => {
    const b = r(c);
    for (const part of c.querySelectorAll('.icon, .ij-source-title, .ij-source-sub')) {
      const p = r(part);
      if (p.bottom > b.bottom + 0.5 || p.top < b.top - 0.5 || p.right > b.right + 0.5 || p.left < b.left - 0.5) {
        out.push(c.dataset.kind + ': ' + part.getAttribute('class') + ' sticks out of its card');
      }
    }
    if (c.scrollHeight > c.clientHeight + 1) { out.push(c.dataset.kind + ': scrollHeight ' + c.scrollHeight + ' > ' + c.clientHeight); }
    const title = r(c.querySelector('.ij-source-title')), sub = r(c.querySelector('.ij-source-sub'));
    if (sub.top < title.bottom - 0.5) { out.push(c.dataset.kind + ': description overlaps its title'); }
    cards.slice(i + 1).forEach((d) => {
      const e = r(d);
      if (b.left < e.right - 0.5 && e.left < b.right - 0.5 && b.top < e.bottom - 0.5 && e.top < b.bottom - 0.5) {
        out.push(c.dataset.kind + ' overlaps ' + d.dataset.kind);
      }
    });
  });
  const last = Math.max(...cards.map((c) => r(c).bottom));
  const h = r(document.getElementById('import-step2'));
  if (h.top < last - 0.5) { out.push('"2. Details" starts at ' + h.top + ' above the cards, which end at ' + last); }
  return out;
}"""


def main():
    html = (UI / "index.html").read_text()
    m = re.search(r'<form id="importform".*?</form>', html, re.S)
    assert m, "the Import form is in index.html"
    page = (
        '<!DOCTYPE html><html><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f'<link rel="stylesheet" href="{(UI / "app.css").as_uri()}"></head>'
        f'<body data-mobile="{{mobile}}"><main>{m.group(0)}</main></body></html>'
    )
    failures = []
    with tempfile.TemporaryDirectory() as d, sync_playwright() as pw:
        exe = os.environ.get("CHROMIUM")
        b = pw.chromium.launch(executable_path=exe) if exe else pw.chromium.launch()
        for width, mobile in [(320, "1"), (360, "1"), (390, "1"), (412, "1"), (600, "1"), (900, "0"), (1280, "0")]:
            for scheme in ("light", "dark"):
                f = pathlib.Path(d) / f"p{width}{scheme}.html"
                f.write_text(page.replace("{mobile}", mobile))
                ctx = b.new_context(viewport={"width": width, "height": 900}, color_scheme=scheme,
                                    device_scale_factor=2)
                pg = ctx.new_page()
                pg.goto(f.as_uri())
                for p in pg.evaluate(CHECK):
                    failures.append(f"{width}px {scheme}: {p}")
                ctx.close()
        b.close()
    for f in failures:
        print("FAIL", f)
    if failures:
        sys.exit(1)
    print("import source cards fit their text at 7 widths in both colour schemes")


main()
