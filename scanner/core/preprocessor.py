"""
Bawbel Scanner - Preprocessing before the engines run.

FP-1: replaces fenced code block content with blank lines.
Suppression comments: replaces the text of bawbel-ignore / bawbel-accept directives with
spaces, so a comment cannot raise findings of its own (issue #122).

Both preserve line numbers so Finding.line values remain accurate.
"""

import re as _re

from scanner.config import SUPPRESSION_COMMENT_MAX_CHARS


def _fence_spans(content: str, marker: str) -> list[tuple[int, int, int]]:
    """
    The closed fences of `content`: start of the opening marker, start and end of the interior.

    What:  a fence is the marker, the rest of its line, and everything up to the next marker.
    Why:   as a regular expression this took a time that grows with the square of the length, on
           a file with many markers and no closed fence.
    How:   str.find from left to right. When a marker has no line break or no closing marker
           after it, no later marker has one either, so the search ends there.

    Sec:   INPUT - untrusted text of any shape; the time is in proportion to its length.
    """
    spans: list[tuple[int, int, int]] = []
    start = content.find(marker)
    while start != -1:
        line_end = content.find("\n", start + len(marker))
        if line_end == -1:
            break
        close = content.find(marker, line_end + 1)
        if close == -1:
            break
        spans.append((start, line_end + 1, close))
        start = content.find(marker, close + len(marker))
    return spans


def _blank_fences(content: str, marker: str) -> str:
    """Replace the interior of each closed fence with its line breaks."""
    pieces: list[str] = []
    pos = 0
    for _, start, end in _fence_spans(content, marker):
        pieces.append(content[pos:start])
        pieces.append("\n" * content.count("\n", start, end))
        pos = end
    pieces.append(content[pos:])
    return "".join(pieces)


def strip_code_fences(content: str) -> str:
    """Replace fenced code block interiors with blank lines, preserving line numbers."""
    return _blank_fences(_blank_fences(content, "```"), "~~~")


def _fence_interiors(content: str) -> list[tuple[int, int]]:
    """
    The spans of `content` that `strip_code_fences` blanks, in the offsets of `content`.

    The same two markers in the same order, so a fence is exactly what is blanked today. The
    second search reads the text with the first one's interiors already gone, as it does in
    `strip_code_fences`; here they are masked with a character of the same width, so the spans of
    the second pass are still offsets of `content`.
    """
    spans = [(start, end) for _, start, end in _fence_spans(content, "```")]
    if spans:
        masked: list[str] = []
        pos = 0
        for start, end in spans:
            masked.append(content[pos:start])
            masked.append(_re.sub(r"[^\n]", "\0", content[start:end]))
            pos = end
        masked.append(content[pos:])
        content_after_first_pass = "".join(masked)
    else:
        content_after_first_pass = content
    spans.extend((start, end) for _, start, end in _fence_spans(content_after_first_pass, "~~~"))
    spans.sort()
    merged: list[tuple[int, int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def fenced_code_text(content: str) -> str:
    """
    The text inside fenced code blocks, and nothing else (issue #315).

    The same length as `content`, with every character outside a fence replaced by a space and
    every line break kept, so a match in it has the line and the column it has in the file. It is
    the part of the file that `strip_code_fences` blanks: the two together are the whole file.
    A fence that is never closed is not a fence here, as it is not in `strip_code_fences`.
    """
    pieces: list[str] = []
    pos = 0
    for start, end in _fence_interiors(content):
        pieces.append(_blank(content[pos:start]))
        pieces.append(content[start:end])
        pos = end
    pieces.append(_blank(content[pos:]))
    return "".join(pieces)


# ── Suppression comments ───────────────────────────────────────────────────────
#
# A bawbel-ignore / bawbel-accept comment is free text: ids, a reason, a reviewer. If the
# engines read it, suppressing one finding can create another (issue #122). The text is
# replaced with spaces before the engines run. Newlines and columns are kept, so finding
# line numbers do not move. The suppression parsers keep reading the original content.
#
# Only when suppressions are honored: under --no-ignore a comment is ordinary text.
# Only well-formed directives are masked. An HTML comment must close within
# SUPPRESSION_COMMENT_MAX_CHARS and hold no second "<!--"; anything else is scanned, so the
# mask cannot swallow content that follows an unterminated or oversized comment.

_DIRECTIVE = r"bawbel-(?:ignore|accept)(?:-start|-end)?"

_HTML_DIRECTIVE_RE = _re.compile(
    rf"<!--\s*{_DIRECTIVE}\b(?:(?!<!--)[\s\S]){{0,{SUPPRESSION_COMMENT_MAX_CHARS}}}?-->",
    _re.IGNORECASE,
)
# "# bawbel-ignore ..." or "// bawbel-accept: ..." to the end of the line. The marker must start
# the line or follow whitespace, so "https://bawbel-ignore.example/" is not a comment.
_LINE_DIRECTIVE_RE = _re.compile(rf"(?<!\S)(?:#|//)\s*{_DIRECTIVE}\b[^\n]*", _re.IGNORECASE)
# Metadata lines that continue a line directive: "# reason: ...", "// reviewer: ...".
_LINE_METADATA_RE = _re.compile(
    r"^[ \t]*(?:#|//)[^\n]*\b(?:reason|reviewer|reviewed|expires)\s*:", _re.IGNORECASE
)


def _blank(text: str) -> str:
    """Spaces of the same length, keeping line breaks."""
    return _re.sub(r"[^\n]", " ", text)


def mask_suppression_comments(content: str) -> str:
    """Replace the text of suppression directives with spaces, preserving layout."""
    masked = _HTML_DIRECTIVE_RE.sub(lambda m: _blank(m.group(0)), content)
    out: list[str] = []
    in_directive = False
    for line in masked.split("\n"):
        match = _LINE_DIRECTIVE_RE.search(line)
        if match:
            line = line[: match.start()] + _blank(line[match.start() :])
            in_directive = True
        elif in_directive and _LINE_METADATA_RE.match(line):
            line = _blank(line)
        else:
            in_directive = False
        out.append(line)
    return "\n".join(out)
