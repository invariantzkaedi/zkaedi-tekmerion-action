#!/usr/bin/env python3
"""ZEP-02 Independent Python RFC 8259 + RFC 8785 (JCS) parser & canonicalizer.

Zero external dependencies. Zero bare `assert` statements (`python -O -B` safe).
Rejects duplicate object keys, non-finite numbers, and lone UTF-16 surrogates.
"""
from __future__ import annotations

import json
import math
from typing import Any


def _no_duplicates_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k == "__proto__":
            raise ValueError("Forbidden object key: __proto__")
        if k in out:
            raise ValueError(f"Duplicate JSON object key: {k}")
        _validate_no_surrogates(k)
        out[k] = v
    return out


def _reject_non_finite_constant(val: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {val}")


def _validate_no_surrogates(text: str) -> None:
    try:
        text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(f"Unpaired UTF-16 surrogate rejected: {exc}") from exc


def parse_strict_json(text: str) -> Any:
    if not isinstance(text, str):
        raise TypeError("JSON input must be str")
    parsed = json.loads(
        text,
        object_pairs_hook=_no_duplicates_object_pairs_hook,
        parse_constant=_reject_non_finite_constant,
    )
    _check_tree_strings(parsed)
    return parsed


def _check_tree_strings(val: Any) -> None:
    if isinstance(val, str):
        _validate_no_surrogates(val)
    elif isinstance(val, list):
        for item in val:
            _check_tree_strings(item)
    elif isinstance(val, dict):
        for k, v in val.items():
            _validate_no_surrogates(k)
            _check_tree_strings(v)


def format_es6_number(num: float | int) -> str:
    """Exact ECMA-262 / RFC 8785 binary64 number serialization."""
    if isinstance(num, bool):
        raise TypeError("Boolean passed to format_es6_number")
    if isinstance(num, int):
        # Convert ints representable as exact float through float path if within IEEE-754 integer range
        if abs(num) <= (1 << 53):
            fval = float(num)
        else:
            return str(num)
    else:
        fval = float(num)

    if not math.isfinite(fval):
        raise ValueError(f"Non-finite float rejected in JCS: {fval}")
    if fval == 0.0:
        return "0"

    sign = "-" if math.copysign(1.0, fval) < 0 else ""
    abs_val = abs(fval)

    # Python's repr(float) uses David Gay's dtoa shortest round-trip decimal representation.
    rep = repr(abs_val)
    if "e" in rep or "E" in rep:
        mant_str, exp_str = rep.lower().split("e")
        exp_val = int(exp_str)
        digits = mant_str.replace(".", "")
        dot_pos = mant_str.index(".") if "." in mant_str else len(mant_str)
        n = dot_pos + exp_val
    else:
        if "." in rep:
            int_part, frac_part = rep.split(".")
            if int_part == "0":
                trimmed = frac_part.lstrip("0")
                leading_zeros = len(frac_part) - len(trimmed)
                digits = trimmed.rstrip("0")
                n = -leading_zeros
            else:
                digits = (int_part + frac_part).rstrip("0")
                n = len(int_part)
        else:
            digits = rep.rstrip("0")
            n = len(rep)

    digits = digits.rstrip("0") or "0"
    k = len(digits)

    # ECMA-262 7.1.12.1 NumberToString rules
    if k <= n <= 21:
        body = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        body = f"{digits[:n]}.{digits[n:]}"
    elif -6 < n <= 0:
        body = f"0.{'0' * (-n)}{digits}"
    elif k == 1:
        e_sign = "+" if (n - 1) >= 0 else "-"
        body = f"{digits}e{e_sign}{abs(n - 1)}"
    else:
        e_sign = "+" if (n - 1) >= 0 else "-"
        body = f"{digits[0]}.{digits[1:]}e{e_sign}{abs(n - 1)}"
    return f"{sign}{body}"


def _escape_jcs_string(s: str) -> str:
    _validate_no_surrogates(s)
    out = ['"']
    for ch in s:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0D:
            out.append("\\r")
        elif code == 0x09:
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16_sort_key(s: str) -> bytes:
    return s.encode("utf-16-be")


def canonicalize_jcs(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return format_es6_number(value)
    if isinstance(value, str):
        return _escape_jcs_string(value)
    if isinstance(value, list):
        return "[" + ",".join(canonicalize_jcs(v) for v in value) + "]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: _utf16_sort_key(kv[0]))
        parts = [f"{_escape_jcs_string(k)}:{canonicalize_jcs(v)}" for k, v in items]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"Unsupported type for JCS canonicalization: {type(value).__name__}")
