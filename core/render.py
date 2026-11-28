"""Fill a master with values and render it. Everything that touches candidate-supplied text lives here.

Threat model: names and addresses are typed by people we do not control. They must come out of the
pipeline as inert text:
  * values are DATA. They are passed into the template as variables and are never themselves parsed as templates
    (so `{{ 7*7 }}` stays literal text; values that even contain template syntax are rejected outright);
  * Jinja runs in a sandbox with StrictUndefined: a missing value is an error, never an empty string;
  * control/bidi characters are stripped, whitespace (including newlines) collapses to single spaces, and
    Markdown punctuation is backslash-escaped, so `# `, `---`, `|`, `![x](http://..)`, `<script>` cannot become
    structure;
  * Markdown is parsed with raw HTML OFF and images/links/references OFF;
  * the PDF engine's URL fetcher refuses every request, so no remote or local resource can ever be loaded."""
from __future__ import annotations

import re
import unicodedata
from typing import Any

from jinja2 import StrictUndefined
from jinja2.sandbox import SandboxedEnvironment

MAX_VALUE_LEN = 600
_MD_SPECIALS = re.compile(r"([\\`*_\[\]<>#|!])")
_LEADING = re.compile(r"^([-+=])|^(\d+)([.)])")
_ALLOWED_FORMAT_CHARS = {"\u200c", "\u200d"}          # ZWNJ/ZWJ are needed to spell some Indic words correctly


class ValueRejected(ValueError):
    """A value cannot be placed in a letter. Names the field, never echoes the value."""


def clean_text(field: str, value: Any) -> str:
    """Normalise one scalar: no control/bidi characters, single spaces, bounded length, no template syntax."""
    if isinstance(value, bool) or value is None:
        raise ValueRejected(f"{field}: missing value")
    text = unicodedata.normalize("NFC", str(value))
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch.isspace():
            out.append(" ")
        elif cat in ("Cc", "Cs", "Co", "Cn") or (cat == "Cf" and ch not in _ALLOWED_FORMAT_CHARS):
            continue                                    # control, surrogate, private-use, unassigned, bidi/format
        else:
            out.append(ch)
    text = re.sub(r" {2,}", " ", "".join(out)).strip()
    if not text:
        raise ValueRejected(f"{field}: empty after cleaning")
    if len(text) > MAX_VALUE_LEN:
        raise ValueRejected(f"{field}: too long ({MAX_VALUE_LEN} characters at most)")
    if "{{" in text or "{%" in text or "{#" in text or "}}" in text or "%}" in text:
        raise ValueRejected(f"{field}: contains template syntax")
    return text


def clean_value(field: str, value: Any) -> str:
    """Make one scalar safe for inclusion in Markdown text (cleaned, then Markdown-escaped)."""
    text = _MD_SPECIALS.sub(r"\\\1", clean_text(field, value))
    m = _LEADING.match(text)
    if m:                                               # a value must not start a list item / rule / heading
        text = ("\\" + text) if m.group(1) else text[:len(m.group(2))] + "\\" + text[len(m.group(2)):]
    return text


_env = SandboxedEnvironment(undefined=StrictUndefined, autoescape=False, keep_trailing_newline=True,
                            trim_blocks=False, lstrip_blocks=False)


def fill(source: str, values: dict) -> str:
    """Render the (already scanned) template source with cleaned values. comp_rows is a list of row dicts."""
    ctx: dict[str, Any] = {}
    for key, value in values.items():
        if key == "comp_rows":
            ctx[key] = [{k: (v if k == "is_total" else clean_value(f"comp_rows.{k}", v)) for k, v in row.items()}
                        for row in value]
        else:
            ctx[key] = clean_value(key, value)
    return _env.from_string(source).render(**ctx)


# ----------------------------------------------------------------------------------------- markdown -> html
_ALERT = re.compile(r"^> \[!(CAUTION|IMPORTANT|NOTE|WARNING|TIP)\]\s*$", re.M)


def to_html(markdown_text: str) -> str:
    from markdown_it import MarkdownIt
    text = _ALERT.sub(lambda m: f"> **{m.group(1).title()}**", markdown_text)          # GitHub alerts -> plain label
    md = (MarkdownIt("commonmark", {"html": False, "breaks": True, "linkify": False})
          .enable("table").disable(["image", "link", "autolink", "reference"]))
    body = md.render(text)
    body = re.sub(r"<p>((?:(?!</p>).)*?)</p>(\s*<table>)", r'<p class="keep">\1</p>\2', body, flags=re.S)
    return ("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Offer letter</title></head>"
            f"<body>{body}</body></html>")


CSS = """
@page { size: A4; margin: 24mm 18mm 20mm 18mm;
  @bottom-center { content: "Page " counter(page) " of " counter(pages); font: 8pt "DejaVu Sans"; color: #555; } }
body { overflow-wrap: anywhere; word-break: break-word; }
html { font-family: "DejaVu Sans", "Lohit Devanagari", sans-serif; font-size: 9.6pt; line-height: 1.45; color: #111; }
h1 { font-size: 15pt; margin: 0 0 2pt; letter-spacing: .02em; }
h2 { font-size: 11.5pt; margin: 12pt 0 3pt; page-break-after: avoid; }
h3 { font-size: 10.5pt; margin: 10pt 0 3pt; page-break-after: avoid; }
p { margin: 0 0 6pt; orphans: 3; widows: 3; }
p.keep { break-after: avoid; page-break-after: avoid; }
hr { border: 0; border-top: .6pt solid #999; margin: 8pt 0; }
table { width: 100%; border-collapse: collapse; margin: 6pt 0 8pt; page-break-inside: avoid; }
th, td { border: .6pt solid #888; padding: 3pt 6pt; text-align: left; }
th { background: #eee; }
td:nth-child(n+2), th:nth-child(n+2) { text-align: right; white-space: nowrap; }
blockquote { margin: 6pt 0; padding: 4pt 8pt; border-left: 2.5pt solid #9b1c1c; background: #faf3f3; font-size: 9pt; }
blockquote p { margin: 0 0 3pt; }
ul, ol { margin: 0 0 6pt 14pt; padding: 0; }
"""


def _deny(url, *args, **kwargs):
    raise ValueError("resource loading is disabled")


def to_pdf(html: str) -> bytes:
    from weasyprint import CSS as WCSS
    from weasyprint import HTML
    return HTML(string=html, base_url=None, url_fetcher=_deny).write_pdf(
        stylesheets=[WCSS(string=CSS, url_fetcher=_deny)])
