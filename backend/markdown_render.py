"""Markdown rendering with a server-side nh3 whitelist.

Raw HTML is disabled by default. Even when an administrator enables raw HTML,
the output is sanitised with a strict tag/attribute whitelist before it reaches
the browser; the front-end applies DOMPurify once more as defence in depth.
"""

from __future__ import annotations

import re

import markdown
import nh3

STRICT_TAGS = {
    "p",
    "br",
    "hr",
    "strong",
    "b",
    "em",
    "i",
    "u",
    "s",
    "del",
    "code",
    "pre",
    "blockquote",
    "ul",
    "ol",
    "li",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "a",
    "img",
    "table",
    "thead",
    "tbody",
    "tfoot",
    "tr",
    "th",
    "td",
    "sup",
    "sub",
}

RICH_TAGS = STRICT_TAGS | {
    "div",
    "span",
    "details",
    "summary",
    "figure",
    "figcaption",
    "kbd",
    "mark",
    "dl",
    "dt",
    "dd",
    "abbr",
    "small",
}

ATTRIBUTES = {
    "a": {"href", "title", "target"},
    "img": {"src", "alt", "title", "width", "height"},
    "code": {"class"},
    "ol": {"start"},
    "th": {"colspan", "rowspan", "align"},
    "td": {"colspan", "rowspan", "align"},
}

CLEAN_CONTENT_TAGS = {
    "script",
    "style",
    "iframe",
    "object",
    "embed",
    "form",
    "input",
    "textarea",
    "select",
    "button",
    "noscript",
    "template",
}

EXTENSIONS = ["fenced_code", "tables", "sane_lists", "nl2br"]
CODE_BLOCK_RE = re.compile(r"```[\s\S]*?```|~~~[\s\S]*?~~~")
INLINE_CODE_RE = re.compile(r"`[^`\n]*`")


def _escape_raw_html(source: str) -> str:
    """Escape HTML outside code spans so raw HTML is rendered as text."""
    tokens: list[str] = []

    def stash(match: re.Match) -> str:
        tokens.append(match.group(0))
        return f"\x00{len(tokens) - 1}\x00"

    text = CODE_BLOCK_RE.sub(stash, source)
    text = INLINE_CODE_RE.sub(stash, text)
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    for index, token in enumerate(tokens):
        text = text.replace(f"\x00{index}\x00", token)
    return text


def render_markdown(text: str, allow_html: bool = False) -> str:
    source = (text or "")[:50000]
    if not source.strip():
        return ""
    if not allow_html:
        source = _escape_raw_html(source)
    html = markdown.markdown(source, extensions=EXTENSIONS, output_format="html5")
    return nh3.clean(
        html,
        tags=RICH_TAGS if allow_html else STRICT_TAGS,
        attributes=ATTRIBUTES,
        clean_content_tags=CLEAN_CONTENT_TAGS,
        url_schemes={"http", "https", "mailto"},
        link_rel="noopener noreferrer nofollow",
        strip_comments=True,
    )


def plain_text(text: str, limit: int = 160) -> str:
    """Rough text extraction for previews."""
    html = render_markdown(text, allow_html=False)
    out: list[str] = []
    in_tag = False
    for char in html:
        if char == "<":
            in_tag = True
            continue
        if char == ">":
            in_tag = False
            continue
        if not in_tag:
            out.append(char)
    cleaned = " ".join("".join(out).split())
    return cleaned[:limit]
