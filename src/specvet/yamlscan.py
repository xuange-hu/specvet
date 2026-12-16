"""A miniature indentation-based YAML reader for OpenAPI documents.

Why not PyYAML: an API-spec gate is most valuable exactly where installing
packages is hardest — slim containers, air-gapped runners, `uvx` cold starts
with no build toolchain. OpenAPI files also use only a narrow YAML subset, so
a purpose-built reader is both smaller and more useful: every scalar keeps the
1-based line number it came from, which is what makes findings carry evidence
instead of opinions.

Supported subset:
  * block mappings and block sequences, arbitrarily nested
  * plain, single-quoted and double-quoted scalars (with backslash escapes)
  * block scalars: ``|`` ``|-`` ``|+`` ``>`` ``>-`` ``>+``
  * flat flow collections: ``[a, b]`` and ``{a: b, c: d}``
  * comments, blank lines, and ``---``/``...`` document markers

Deliberately unsupported (and irrelevant for API descriptions): anchors,
aliases, merge keys, multi-document streams, complex keys, tabs for
indentation.
"""

from __future__ import annotations

import re
from typing import Any

__all__ = ["L", "M", "S", "YamlError", "load_all", "loads"]


class YamlError(ValueError):
    """Raised when a file is not valid in the supported subset."""


class S(str):
    """A scalar that remembers its source line."""

    line: int

    def __new__(cls, value: str = "", line: int = 0):  # returns an S instance
        """str is immutable: the line number must be attached here, not in __init__."""
        obj = super().__new__(cls, value)
        obj.line = line
        return obj


class M(dict):
    """A mapping that remembers the line of every key."""

    def __init__(self, line: int = 0) -> None:
        super().__init__()
        self.line = line
        self.klines: dict[str, int] = {}


class L(list):
    """A sequence that remembers the line of every element."""

    def __init__(self, line: int = 0) -> None:
        super().__init__()
        self.line = line
        self.ilines: dict[int, int] = {}


_ESCAPES = {
    "n": "\n",
    "t": "\t",
    "r": "\r",
    "0": "\0",
    "\\": "\\",
    '"': '"',
    "/": "/",
}


def _unescape(text: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text):
            nxt = text[i + 1]
            out.append(_ESCAPES.get(nxt, nxt))
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _split_key(content: str) -> tuple[str, str] | None:
    """Split ``key: rest`` at the first structural colon (quote-aware)."""
    quote: str | None = None
    for idx, ch in enumerate(content):
        if quote:
            if ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
            continue
        # structural colon: end-of-line, or followed by a space
        if ch == ":" and (idx + 1 == len(content) or content[idx + 1] in " \t"):
            return content[:idx].strip(), content[idx + 1 :].strip()
    return None


def _strip_comment(text: str) -> str:
    """Drop a trailing ``# comment`` from a plain scalar (quote-aware).

    Without this, `id-token: write   # required for OIDC` parses as the whole
    string — which silently corrupts every scalar that carries a note.
    """
    quote: str | None = None
    out: list[str] = []
    for i, ch in enumerate(text):
        if quote:
            out.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
            out.append(ch)
            continue
        if ch == "#" and (i == 0 or text[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _unquote(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        inner = text[1:-1]
        return _unescape(inner) if text[0] == '"' else inner.replace("''", "'")
    return text


def _flow_scalar(token: str, depth: int = 0) -> Any:
    token = token.strip()
    if token in ("", "~", "null", "Null", "NULL"):
        return None
    if token in ("true", "True", "TRUE", "yes", "on"):
        return True
    if token in ("false", "False", "FALSE", "no", "off"):
        return False
    if len(token) >= 2 and token[0] == token[-1] and token[0] in "\"'":
        return _unquote(token)
    if token.startswith(("[", "{")):
        return _flow(token, depth + 1)
    try:
        return int(token)
    except ValueError:
        pass
    try:
        return float(token)
    except ValueError:
        pass
    return token


def _split_flow(body: str) -> list[str]:
    """Split a flat flow collection body on top-level commas."""
    parts: list[str] = []
    depth = 0
    quote: str | None = None
    cur: list[str] = []
    for ch in body:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
            cur.append(ch)
        elif ch in "[{":
            depth += 1
            cur.append(ch)
        elif ch in "]}":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        parts.append("".join(cur))
    return [p.strip() for p in parts]


def _flow(text: str, depth: int = 0) -> Any:
    # A spec is untrusted input; an unbalanced flow opener (`key: [see`
    # or a pathological `[[[[...`) otherwise ping-pongs _flow/_flow_scalar
    # until the interpreter's recursion limit fires a RecursionError that
    # escapes the scanner as a crash. Cap the nesting and raise ValueError,
    # which load_text converts into a LoadError.
    if depth > 64:
        raise ValueError("flow collection nested too deep")
    text = text.strip()
    if text.startswith("[") and text.endswith("]"):
        out = L()
        for i, part in enumerate(_split_flow(text[1:-1])):
            out.append(_flow_scalar(part, depth + 1))
            out.ilines[i] = 0
        return out
    if text.startswith("{") and text.endswith("}"):
        out = M()
        for part in _split_flow(text[1:-1]):
            kv = _split_key(part)
            if kv is None:
                continue
            key, rest = kv
            key = _unquote(key)
            value = _flow_scalar(rest, depth + 1) if rest else None
            if isinstance(value, str) and not isinstance(value, S):
                value = S(value)
            out[key] = value
            out.klines[key] = 0
        return out
    return _flow_scalar(text)


class _Parser:
    def __init__(self, text: str) -> None:
        self.lines = text.splitlines()
        self.i = 0

    # -- line helpers ----------------------------------------------------
    def _skip_noise(self) -> None:
        while self.i < len(self.lines):
            s = self.lines[self.i].strip()
            if not s or s.startswith("#") or s in ("---", "..."):
                self.i += 1
                continue
            break

    def _cur(self) -> tuple[int, str] | None:
        """Return (indent, content) of the next structural line, or None."""
        self._skip_noise()
        if self.i >= len(self.lines):
            return None
        raw = self.lines[self.i]
        indent = len(raw) - len(raw.lstrip(" \t"))
        return indent, raw.strip()

    def _lineno(self) -> int:
        return self.i + 1

    def _indent_of(self, raw: str) -> int:
        return len(raw) - len(raw.lstrip(" \t"))

    # -- entry -----------------------------------------------------------
    def parse_document(self) -> Any:
        node = self.parse_node(0)
        return node if node is not None else M()

    def parse_node(self, indent: int) -> Any:
        cur = self._cur()
        if cur is None:
            return None
        ind, content = cur
        if ind < indent:
            return None
        if content == "-" or content.startswith("- "):
            return self.parse_seq(ind)
        if _split_key(content) is not None:
            return self.parse_map(ind)
        # a bare scalar document
        self.i += 1
        return S(_unquote(content), self._lineno() - 1)

    def parse_map(self, indent: int) -> M:
        out = M()
        first = True
        while True:
            cur = self._cur()
            if cur is None:
                break
            ind, content = cur
            if ind < indent:
                break
            if ind > indent and first:
                break
            if content == "-" or content.startswith("- "):
                break
            kv = _split_key(content)
            if kv is None:
                # Not a mapping line at this level: bail out rather than
                # silently dropping content we do not understand.
                raise YamlError(f"line {self._lineno()}: expected 'key: value', got {content!r}")
            key_raw, rest = kv
            rest = _strip_comment(rest)
            key = _unquote(key_raw)
            line = self._lineno()
            self.i += 1
            if rest.startswith(("|", ">")) and rest[:2].rstrip("+-") in ("|", ">"):
                out[key] = S(self._block_scalar(rest, indent), line)
            elif rest:
                out[key] = self._value(rest, line)
            else:
                child = self._child(indent, allow_same_indent_seq=True)
                out[key] = child if child is not None else None
            out.klines[key] = line
            out.line = out.line or line
            first = False
        return out

    def parse_seq(self, indent: int) -> L:
        out = L()
        idx = 0
        while True:
            cur = self._cur()
            if cur is None:
                break
            ind, content = cur
            if ind != indent or not (content == "-" or content.startswith("- ")):
                break
            rest = _strip_comment(content[1:])
            offset = len(rest) - len(rest.lstrip(" \t"))
            child_indent = indent + 1 + offset
            line = self._lineno()
            self.i += 1
            item: Any
            if not rest.strip():
                item = self._child(indent)
            elif rest.strip().startswith(("{", "[")):
                # A flow collection as a sequence item -- `- {name: id, in: path}`
                # is the normal way to write an OpenAPI parameter. Checking for
                # `key: value` first would find the colon *inside* the braces
                # and re-inject the whole item as a mapping line, which is how
                # this reader used to lose every parameter written that way.
                item = self._value(rest.strip(), line)
                out.append(item)
                out.ilines[idx] = line
                out.line = out.line or line
                idx += 1
                continue
            else:
                kv = _split_key(rest.strip())
                if kv is not None:
                    # inline start of a mapping item: re-inject as a virtual
                    # line so parse_map consumes it plus its siblings.
                    self.lines[self.i - 1] = " " * child_indent + rest.strip()
                    self.i -= 1
                    item = self.parse_map(child_indent)
                else:
                    item = self._value(rest.strip(), line)
                    # 纯标量项同样要入列表。只记行号不 append，会让
                    # `enum:` / `required:` / `tags:` / `schemes:` 这些
                    # 只写标量的块序列全部变成空列表 —— 规则拿到的输入
                    # 是空数组，于是"没发现问题"，而真实值就在文件里。
                    out.append(item)
                    out.ilines[idx] = line
                    out.line = out.line or line
                    idx += 1
                    continue
            out.append(item)
            out.ilines[idx] = line
            out.line = out.line or line
            idx += 1
        return out

    def _child(self, parent_indent: int, allow_same_indent_seq: bool = False) -> Any:
        """Parse the block nested under a ``key:`` line."""
        cur = self._cur()
        if cur is None:
            return None
        ind, content = cur
        is_seq = content == "-" or content.startswith("- ")
        if ind < parent_indent:
            return None
        if ind == parent_indent:
            # YAML 允许块序列与父键同缩进：`schemes:\n- http`。
            # 旧实现一律返回 None，于是 `schemes` 变空列表、loader 补上
            # 默认的 https，一个明文 HTTP 的 API 被判定"安全"；
            # 更糟的是 `-` 行会让 parse_map 的循环直接 break，
            # 其后的 `paths` 整段消失（报告里表现为 "0 operations"）。
            # 只在 `key:` 取值位置开放；`-` 自身子节点仍必须更深。
            if allow_same_indent_seq and is_seq:
                return self.parse_seq(ind)
            return None
        if is_seq:
            return self.parse_seq(ind)
        if _split_key(content) is not None:
            return self.parse_map(ind)
        # continuation/plain multi-line scalar
        parts: list[str] = []
        while True:
            cur = self._cur()
            if cur is None:
                break
            ind2, content2 = cur
            if ind2 <= parent_indent:
                break
            parts.append(content2)
            self.i += 1
        return S(" ".join(parts), self._lineno())

    def _value(self, rest: str, line: int) -> Any:
        rest = _strip_comment(rest).strip()
        if rest.startswith(("[", "{")):
            # flow collection: support nested brackets across continuation lines
            buf = rest
            while buf.count("[") != buf.count("]") or buf.count("{") != buf.count("}"):
                self._skip_noise()
                if self.i >= len(self.lines):
                    break
                buf += " " + self.lines[self.i].strip()
                self.i += 1
            return _flow(buf)
        if len(rest) >= 2 and rest[0] == rest[-1] and rest[0] in "\"'":
            return S(_unquote(rest), line)
        value = _flow_scalar(rest)
        return value if not isinstance(value, str) else S(value, line)

    def _block_scalar(self, marker: str, parent_indent: int) -> str:
        style = marker[0]
        chomp = ""
        if len(marker) > 1 and marker[1] in "+-":
            chomp = marker[1]
        base: int | None = None
        for raw in self.lines[self.i :]:
            if not raw.strip():
                continue
            base = len(raw) - len(raw.lstrip(" \t"))
            break
        if base is None or base <= parent_indent:
            return ""
        body: list[str] = []
        while self.i < len(self.lines):
            raw = self.lines[self.i]
            if not raw.strip():
                body.append("")
                self.i += 1
                continue
            if self._indent_of(raw) < base:
                break
            body.append(raw[base:])
            self.i += 1
        while body and not body[-1]:
            body.pop()
        # `|` keeps line structure (script bodies depend on it); `>` folds it.
        text = "\n".join(body) if style == "|" else " ".join(body)
        if chomp != "-":
            text += "\n"
        return text


def loads(text: str) -> Any:
    """Parse the first document of ``text`` into S/M/L structures."""
    text = text.replace("\t", "  ").replace("\r\n", "\n").replace("\r", "\n")
    if not text.strip():
        return M()
    return _Parser(text).parse_document()


def load_all(text: str) -> list[Any]:
    """Parse every document in a multi-document stream.

    Split on ``---`` before parsing: the per-document reader treats document
    markers as noise, so without this split the second document would be
    merged into the first instead of returned separately.
    """
    text = text.replace("\t", "  ").replace("\r\n", "\n").replace("\r", "\n")
    docs: list[Any] = []
    for chunk in re.split(r"(?m)^---\s*$", text):
        if not chunk.strip():
            continue
        docs.append(_Parser(chunk).parse_document())
    return docs or [M()]
