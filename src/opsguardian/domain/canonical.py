"""Canonical JSON for the shared 2.3 wire contract."""

import hashlib
import json
import math


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError("nonfinite JSON number")


def _validate_json(value, *, allow_float):
    if isinstance(value, str):
        value.encode("utf-8", errors="strict")
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("JSON object keys must be strings")
            _validate_json(key, allow_float=allow_float)
            _validate_json(item, allow_float=allow_float)
    elif isinstance(value, list):
        for item in value:
            _validate_json(item, allow_float=allow_float)
    elif isinstance(value, float):
        if not allow_float or not math.isfinite(value):
            raise ValueError("number is not permitted")
    elif value is not None and type(value) not in (bool, int):
        raise ValueError("value is not JSON")


def parse_json(raw: bytes):
    """Decode strict JSON before passing the value to a domain validator."""
    value = json.loads(
        raw.decode("utf-8"), object_pairs_hook=_object,
        parse_constant=_reject_constant,
    )
    _validate_json(value, allow_float=True)
    return value


def canonical_json(value, *, allow_float=False) -> bytes:
    _validate_json(value, allow_float=allow_float)
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def canonical_sha256(value) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()
