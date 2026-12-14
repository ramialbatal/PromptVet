"""Helpers shared by the PromptVet scripts: reading JSON safely, writing files safely, plain text.

Standard library only. Every script reads files that an audited repository or a model
helped write, so nothing here trusts their shape.
"""
from __future__ import annotations

import json
import os
import re
import stat
import tempfile


class InputError(ValueError):
    """An input file that cannot be used. The message is written for the person running the script."""


def _no_duplicate_keys(pairs):
    seen = {}
    for k, v in pairs:
        if k in seen:
            raise ValueError(f'the key "{k}" appears twice in one object')
        seen[k] = v
    return seen


def _no_constants(name):
    raise ValueError(f"{name} is not valid JSON")


def load_json(path):
    """Parse a JSON file strictly: no duplicate keys, no NaN or Infinity, no lone surrogates.

    Raises InputError with a readable message for anything that is not usable JSON.
    """
    try:
        with open(path, encoding="utf-8") as fh:
            raw = fh.read()
    except OSError as ex:
        raise InputError(f"Cannot read {path}: {ex.strerror or ex}") from None
    except UnicodeDecodeError as ex:
        raise InputError(f"Cannot read {path}: not UTF-8 text ({ex.reason} at byte {ex.start})") from None
    try:
        data = json.loads(raw, object_pairs_hook=_no_duplicate_keys, parse_constant=_no_constants)
    except RecursionError:
        raise InputError(f"{path}: nested too deeply to be a real record") from None
    except ValueError as ex:
        hint = " (looks like JSONL: write the results with -o file.json)" if raw.lstrip().startswith("{") and "\n{" in raw else ""
        raise InputError(f"{path}: not valid JSON{hint} ({ex})") from None
    bad = first_lone_surrogate(data)
    if bad:
        raise InputError(f"{path}: {bad} holds a broken character (a lone UTF-16 surrogate)")
    return data


def first_lone_surrogate(x, where="$"):
    """The location of the first string holding a lone surrogate (cannot be written as UTF-8), or None."""
    stack = [(x, where)]
    while stack:
        v, w = stack.pop()
        if isinstance(v, str):
            try:
                v.encode("utf-8")
            except UnicodeEncodeError:
                return w
        elif isinstance(v, dict):
            for k, y in v.items():
                stack.append((k, w))
                stack.append((y, f"{w}.{k}"))
        elif isinstance(v, list):
            stack.extend((y, f"{w}[{i}]") for i, y in enumerate(v))
    return None


def write_atomic(path, text, inside=None):
    """Replace `path` with `text` (UTF-8, \n line ends) so a reader never sees half a file.

    A symlink at `path` is replaced, never followed: an audited repository can plant
    `prompt-audit/dashboard.html -> ~/.bashrc`, and following it would overwrite that file.
    With `inside` (a folder), every folder between it and `path` must be a real folder too.
    Keeps a regular file's permissions, uses a unique temporary name, and removes it on failure.
    """
    target = os.path.abspath(path)
    folder = os.path.dirname(target)
    if inside is not None:
        link = linked_folder(folder, inside)
        if link:
            raise InputError(f"Refusing to write {path}: {link} is a symlink")
    os.makedirs(folder, exist_ok=True)
    if os.path.isdir(target) and not os.path.islink(target):
        raise InputError(f"Cannot write {path}: it is a folder")
    data = text.encode("utf-8", errors="replace")
    fd, tmp = tempfile.mkstemp(prefix=".tmp-" + os.path.basename(target)[:40] + ".", dir=folder)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            st = os.lstat(target)
            mode = stat.S_IMODE(st.st_mode) if stat.S_ISREG(st.st_mode) else 0o644
        except OSError:
            mode = 0o644
        os.chmod(tmp, mode)
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def linked_folder(folder, inside):
    """The first folder from `inside` down to `folder` that is a symlink, or None.
    Folders above `inside` are the user's own business (on macOS /tmp is a link)."""
    folder, inside = os.path.abspath(folder), os.path.abspath(inside)
    try:
        rel = os.path.relpath(folder, inside)
    except ValueError:              # another drive on Windows
        return None
    if rel == "." or rel.startswith(".."):
        return None
    cur = inside
    for part in rel.split(os.sep):
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            return cur
    return None


def same_file(a, b):
    """True when two paths name the same file (whether or not it exists yet)."""
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


# Control characters, and the bidirectional overrides that make text read differently from
# what it holds ("Trojan Source"). Line breaks are whitespace and go with str.split().
_INVISIBLE = re.compile("[\x00-\x08\x0e-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩﻿]")


def one_line(x):
    """Any value as one line of plain text: every line break, control and direction character
    becomes a space, runs of space collapse, and lone surrogates become U+FFFD."""
    s = str("" if x is None else x)
    s = s.encode("utf-8", "surrogatepass").decode("utf-8", "replace") if _has_surrogate(s) else s
    return " ".join(_INVISIBLE.sub(" ", s).split())


def _has_surrogate(s):
    try:
        s.encode("utf-8")
        return False
    except UnicodeEncodeError:
        return True


def md_text(x, limit=None):
    """Untrusted text as one line of inert Markdown: no headings, links, HTML, emphasis or table breaks."""
    x = one_line(x)
    if limit and len(x) > limit:
        x = x[:limit - 1] + "…"
    return re.sub(r"([\\`*_\[\]<>|#!~])", r"\\\1", x)


def md_code(x, limit=None):
    """Untrusted text as one inline code span it cannot break out of."""
    x = one_line(x)
    if limit and len(x) > limit:
        x = x[:limit - 1] + "…"
    ticks = "`" * (max((len(m) for m in re.findall(r"`+", x)), default=0) + 1)
    pad = " " if x.startswith("`") or x.endswith("`") or not x else ""
    return f"{ticks}{pad}{x}{pad}{ticks}"


def as_dict(x):
    return x if isinstance(x, dict) else {}


def as_list(x):
    return x if isinstance(x, list) else []
