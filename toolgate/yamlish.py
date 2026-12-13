"""A deliberately small YAML subset loader.

ToolGate is stdlib-first, so policy files and test cases are parsed with this
module instead of PyYAML.  It supports the subset used by the repo:

* nested mappings and block sequences (including sequences of mappings)
* plain, single-quoted and double-quoted scalars
* literal (``|``) and folded (``>``) block scalars
* flow sequences (``[a, b]``) and flow mappings (``{a: b}``)
* comments, booleans, null and int/float scalars

Anything outside that subset raises :class:`YamlError` instead of being
silently misread.
"""

from __future__ import annotations

import json
from dataclasses import dataclass


class YamlError(ValueError):
    pass


@dataclass
class _Line:
    indent: int
    text: str
    number: int


_TRUE = {"true", "True", "TRUE", "yes", "Yes", "on", "On"}
_FALSE = {"false", "False", "FALSE", "no", "No", "off", "Off"}
_NULL = {"null", "Null", "NULL", "~", ""}


def loads(source: str) -> object:
    lines = _prepare(source)
    if not lines:
        return None
    value, index = _parse_block(lines, 0, lines[0].indent)
    if index != len(lines):
        raise YamlError(f"unexpected content at line {lines[index].number}")
    return value


def load_file(path: str) -> object:
    with open(path, encoding="utf-8") as handle:
        return loads(handle.read())


def _prepare(source: str) -> list[_Line]:
    prepared: list[_Line] = []
    for number, raw in enumerate(source.splitlines(), start=1):
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise YamlError(f"tabs are not valid indentation (line {number})")
        stripped = _strip_comment(raw).rstrip()
        if not stripped.strip() or stripped.strip() in {"---", "..."}:
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        prepared.append(_Line(indent, stripped[indent:], number))
    return prepared


def _strip_comment(line: str) -> str:
    quote: str | None = None
    index = 0
    while index < len(line):
        char = line[index]
        if quote:
            if char == "\\" and quote == '"':
                index += 2
                continue
            if char == quote:
                quote = None
        elif char in ("'", '"'):
            quote = char
        elif char == "#" and (index == 0 or line[index - 1] in (" ", "\t")):
            return line[:index]
        index += 1
    return line


def _parse_block(lines: list[_Line], index: int, indent: int) -> tuple[object, int]:
    if index >= len(lines):
        return None, index
    if lines[index].text.startswith("- ") or lines[index].text == "-":
        return _parse_sequence(lines, index, indent)
    return _parse_mapping(lines, index, indent)


def _parse_sequence(lines: list[_Line], index: int, indent: int) -> tuple[list, int]:
    items: list = []
    while index < len(lines) and lines[index].indent == indent and (
        lines[index].text.startswith("- ") or lines[index].text == "-"
    ):
        line = lines[index]
        rest = line.text[1:].lstrip()
        if not rest:
            index += 1
            if index < len(lines) and lines[index].indent > indent:
                value, index = _parse_block(lines, index, lines[index].indent)
            else:
                value = None
            items.append(value)
            continue
        # "- key: value" starts a mapping whose first key sits at indent+2
        if _looks_like_mapping(rest):
            child_indent = indent + 2
            synthetic = _Line(child_indent, rest, line.number)
            block = [synthetic] + lines[index + 1 :]
            value, consumed = _parse_mapping(block, 0, child_indent)
            index += consumed
            items.append(value)
        else:
            items.append(_parse_scalar(rest))
            index += 1
    return items, index


def _parse_mapping(lines: list[_Line], index: int, indent: int) -> tuple[dict, int]:
    mapping: dict = {}
    while index < len(lines) and lines[index].indent == indent:
        line = lines[index]
        key, rest = _split_key(line.text, line.number)
        if rest in ("|", "|-", "|+", ">", ">-", ">+"):
            index += 1
            text, index = _parse_block_scalar(lines, index, indent, rest)
            mapping[key] = text
            continue
        if rest:
            mapping[key] = _parse_scalar(rest)
            index += 1
            continue
        index += 1
        if index < len(lines) and lines[index].indent > indent:
            value, index = _parse_block(lines, index, lines[index].indent)
        elif index < len(lines) and lines[index].indent == indent and (
            lines[index].text.startswith("- ") or lines[index].text == "-"
        ):
            value, index = _parse_sequence(lines, index, indent)
        else:
            value = None
        mapping[key] = value
    return mapping, index


def _parse_block_scalar(
    lines: list[_Line], index: int, parent_indent: int, marker: str
) -> tuple[str, int]:
    collected: list[str] = []
    block_indent: int | None = None
    while index < len(lines) and lines[index].indent > parent_indent:
        line = lines[index]
        if block_indent is None:
            block_indent = line.indent
        collected.append(" " * (line.indent - block_indent) + line.text)
        index += 1
    if marker.startswith(">"):
        text = " ".join(part.strip() for part in collected)
    else:
        text = "\n".join(collected)
    if "-" in marker:
        text = text.rstrip("\n")
    elif "+" not in marker:
        text = text.rstrip("\n") + "\n"
    return text, index


def _looks_like_mapping(text: str) -> bool:
    try:
        _split_key(text, 0)
        return True
    except YamlError:
        return False


def _split_key(text: str, number: int) -> tuple[str, str]:
    quote: str | None = None
    depth = 0
    index = 0
    while index < len(text):
        char = text[index]
        if quote:
            if char == "\\" and quote == '"':
                index += 2
                continue
            if char == quote:
                quote = None
        elif char in ("'", '"'):
            quote = char
        elif char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
        elif char == ":" and depth == 0:
            if index + 1 == len(text) or text[index + 1] in (" ", "\t"):
                key = text[:index].strip()
                if not key:
                    raise YamlError(f"empty key at line {number}")
                return _unquote(key), text[index + 1 :].strip()
        index += 1
    raise YamlError(f"expected 'key: value' at line {number}")


def _unquote(text: str) -> str:
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        return _parse_scalar(text)
    return text


def _parse_scalar(text: str) -> object:
    text = text.strip()
    if not text:
        return None
    if text[0] in ("'", '"'):
        return _parse_quoted(text)
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        return [_parse_scalar(part) for part in _split_flow(inner)] if inner else []
    if text.startswith("{") and text.endswith("}"):
        inner = text[1:-1].strip()
        result: dict = {}
        for part in _split_flow(inner):
            key, _, value = part.partition(":")
            result[_unquote(key.strip())] = _parse_scalar(value)
        return result
    if text in _TRUE:
        return True
    if text in _FALSE:
        return False
    if text in _NULL:
        return None
    try:
        return int(text, 0) if text.lower().startswith(("0x", "0o")) else int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        return text


def _split_flow(text: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    quote: str | None = None
    depth = 0
    for char in text:
        if quote:
            current.append(char)
            if char == quote:
                quote = None
        elif char in ("'", '"'):
            quote = char
            current.append(char)
        elif char in "[{":
            depth += 1
            current.append(char)
        elif char in "]}":
            depth -= 1
            current.append(char)
        elif char == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    if "".join(current).strip():
        parts.append("".join(current).strip())
    return parts


def _parse_quoted(text: str) -> str:
    if text[0] == "'":
        if len(text) < 2 or text[-1] != "'":
            raise YamlError(f"unterminated quoted scalar: {text}")
        return text[1:-1].replace("''", "'")
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise YamlError(f"bad double-quoted scalar: {text}") from exc
