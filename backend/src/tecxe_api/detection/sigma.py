"""Phase 45: Sigma rule support.

`compile_sigma(yaml_text)` turns a Sigma rule into the internal rule dict with
condition kind "sigma". `sigma_matches(detection, event_type, payload)`
evaluates it. The evaluator implements the parts of the Sigma spec that
endpoint rules use:

- selections as maps (AND) or lists of maps (OR); list values are OR
- modifiers: contains, startswith, endswith, re, all, cidr, exists
- conditions: and / or / not, parentheses, `1 of sel*`, `all of sel*`, `1 of them`, `all of them`
- case-insensitive string matching and `*` / `?` wildcards, as in Sigma

Unsupported features (aggregations such as `| count()`, `near`) raise SigmaError
at compile time, so a rule never silently means something else.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from functools import lru_cache
from typing import Any

import yaml

# Sigma logsource category -> internal event types.
LOGSOURCE_EVENT_TYPES: dict[str, tuple[str, ...]] = {
    "process_creation": ("process.started",),
    "network_connection": ("network.connection_opened",),
    "dns_query": ("network.dns_query",),
    "dns": ("network.dns_query",),
    "file_event": ("file.created", "file.modified"),
    "file_change": ("file.modified", "file.integrity_changed"),
    "file_delete": ("file.deleted",),
    "registry_set": ("system.registry_value_set",),
    "registry_event": ("system.registry_value_set", "system.registry_key_changed"),
    "registry_add": ("system.registry_key_changed",),
    "ps_script": ("process.script_block",),
    "image_load": ("process.image_loaded",),
    "authentication": ("account.login_failed", "account.login_success"),
}

# Sigma (Sysmon-style) field names -> normalized payload keys.
FIELD_MAP: dict[str, str] = {
    "image": "exe",
    "commandline": "cmdline",
    "parentimage": "parent_exe",
    "parentcommandline": "parent_cmdline",
    "user": "username",
    "targetusername": "username",
    "processid": "pid",
    "parentprocessid": "ppid",
    "originalfilename": "name",
    "processname": "name",
    "destinationip": "remote_ip",
    "destinationport": "remote_port",
    "destinationhostname": "domain",
    "sourceip": "local_ip",
    "queryname": "domain",
    "targetfilename": "path",
    "targetobject": "registry_path",
    "details": "registry_value",
    "scriptblocktext": "script",
    "imageloaded": "loaded_image",
    "sha256": "sha256",
    "md5": "md5",
    "hashes": "sha256",
}

LEVEL_TO_SEVERITY = {
    "informational": "informational",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}
LEVEL_TO_CONFIDENCE = {"informational": 30, "low": 45, "medium": 60, "high": 75, "critical": 85}
SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "re", "all", "cidr", "exists", "i"}


class SigmaError(ValueError):
    pass


# ------------------------------------------------------------------ matching
def _norm_field(field: str) -> tuple[str, list[str]]:
    name, *mods = field.split("|")
    for mod in mods:
        if mod not in SUPPORTED_MODIFIERS:
            raise SigmaError(f"unsupported modifier: {mod}")
    return FIELD_MAP.get(name.lower(), name.lower()), mods


@lru_cache(maxsize=4096)
def _wildcard_regex(pattern: str) -> re.Pattern[str]:
    return re.compile(fnmatch.translate(pattern), re.IGNORECASE | re.DOTALL)


def _match_value(actual: Any, expected: Any, mods: list[str]) -> bool:
    if "exists" in mods:
        return (actual is not None) == bool(expected)
    if actual is None:
        return expected is None
    if expected is None:
        return False
    a = str(actual)
    e = str(expected)
    if "cidr" in mods:
        try:
            return ipaddress.ip_address(a) in ipaddress.ip_network(e, strict=False)
        except ValueError:
            return False
    if "re" in mods:
        try:
            return re.search(e, a) is not None
        except re.error:
            return False
    al, el = a.lower(), e.lower()
    if "contains" in mods:
        return el in al
    if "startswith" in mods:
        return al.startswith(el)
    if "endswith" in mods:
        return al.endswith(el)
    if "*" in e or "?" in e:
        return _wildcard_regex(e).fullmatch(a) is not None
    return al == el


def _match_map(selection: dict[str, Any], payload: dict[str, Any]) -> bool:
    for field, expected in selection.items():
        key, mods = _norm_field(field)
        actual = payload.get(key)
        values = expected if isinstance(expected, list) else [expected]
        if "all" in mods:
            if not all(_match_value(actual, v, mods) for v in values):
                return False
        elif not any(_match_value(actual, v, mods) for v in values):
            return False
    return True


def _match_selection(selection: Any, payload: dict[str, Any]) -> bool:
    if isinstance(selection, dict):
        return _match_map(selection, payload)
    if isinstance(selection, list):
        if all(isinstance(item, dict) for item in selection):
            return any(_match_map(item, payload) for item in selection)
        # keyword list: any value appears anywhere in the payload strings
        text = " ".join(str(v) for v in payload.values()).lower()
        return any(str(k).lower() in text for k in selection)
    return False


# ------------------------------------------------------------------ condition parser
_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def _tokenize(condition: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    condition = condition.strip()
    while pos < len(condition):
        m = _TOKEN.match(condition, pos)
        if not m:
            raise SigmaError(f"cannot parse condition near: {condition[pos:pos + 20]!r}")
        tokens.append(m.group(1))
        pos = m.end()
    if "|" in condition:
        raise SigmaError("aggregation conditions are not supported")
    return tokens


def _eval_condition(tokens: list[str], results: dict[str, bool]) -> bool:
    pos = 0

    def names(pattern: str) -> list[str]:
        if pattern == "them":
            return list(results)
        found = [n for n in results if fnmatch.fnmatchcase(n, pattern)]
        if not found:
            raise SigmaError(f"no selection matches {pattern!r}")
        return found

    def parse_or() -> bool:
        nonlocal pos
        value = parse_and()
        while pos < len(tokens) and tokens[pos].lower() == "or":
            pos += 1
            rhs = parse_and()
            value = value or rhs
        return value

    def parse_and() -> bool:
        nonlocal pos
        value = parse_not()
        while pos < len(tokens) and tokens[pos].lower() == "and":
            pos += 1
            rhs = parse_not()
            value = value and rhs
        return value

    def parse_not() -> bool:
        nonlocal pos
        if pos < len(tokens) and tokens[pos].lower() == "not":
            pos += 1
            return not parse_not()
        return parse_atom()

    def parse_atom() -> bool:
        nonlocal pos
        if pos >= len(tokens):
            raise SigmaError("unexpected end of condition")
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            value = parse_or()
            if pos >= len(tokens) or tokens[pos] != ")":
                raise SigmaError("missing closing parenthesis")
            pos += 1
            return value
        if tok.lower() in ("1", "all") and pos + 1 < len(tokens) and tokens[pos + 1].lower() == "of":
            quantifier = tok.lower()
            if pos + 2 >= len(tokens):
                raise SigmaError("missing selection after 'of'")
            matched = [results[n] for n in names(tokens[pos + 2])]
            pos += 3
            return any(matched) if quantifier == "1" else all(matched)
        pos += 1
        if tok not in results:
            raise SigmaError(f"unknown selection {tok!r}")
        return results[tok]

    value = parse_or()
    if pos != len(tokens):
        raise SigmaError(f"unexpected token {tokens[pos]!r}")
    return value


def sigma_matches(detection: dict[str, Any], payload: dict[str, Any]) -> bool:
    condition = detection.get("condition")
    selections = {k: v for k, v in detection.items() if k != "condition"}
    results = {name: _match_selection(sel, payload) for name, sel in selections.items()}
    conditions = condition if isinstance(condition, list) else [condition]
    return any(_eval_condition(_tokenize(str(c)), results) for c in conditions if c)


# ------------------------------------------------------------------ compiler
def compile_sigma(text: str, rule_id: str | None = None) -> dict[str, Any]:
    """Validate a Sigma YAML rule and return an internal rule definition dict."""
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise SigmaError(f"invalid YAML: {exc}") from exc
    if not isinstance(doc, dict):
        raise SigmaError("Sigma rule must be a mapping")
    detection = doc.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise SigmaError("detection.condition is required")
    logsource = doc.get("logsource") or {}
    category = str(logsource.get("category") or "").lower()
    event_types = LOGSOURCE_EVENT_TYPES.get(category)
    if not event_types:
        raise SigmaError(f"unsupported logsource category: {category or '(none)'}")

    # Validate fields/modifiers and the condition up front.
    selections = {k: v for k, v in detection.items() if k != "condition"}
    for sel in selections.values():
        for item in sel if isinstance(sel, list) else [sel]:
            if isinstance(item, dict):
                for field in item:
                    _norm_field(field)
    dummy = {name: False for name in selections}
    for cond in detection["condition"] if isinstance(detection["condition"], list) else [detection["condition"]]:
        _eval_condition(_tokenize(str(cond)), dummy)

    level = str(doc.get("level") or "medium").lower()
    techniques = []
    for tag in doc.get("tags") or []:
        tag = str(tag).lower()
        if tag.startswith("attack.t") and tag[8:9].isdigit():
            techniques.append(tag[7:].upper())
    sigma_id = str(doc.get("id") or "")
    return {
        "id": rule_id or f"SIGMA-{sigma_id[:36] or 'custom'}",
        "name": str(doc.get("title") or "Sigma rule")[:200],
        "category": event_types[0].split(".")[0],
        "description": str(doc.get("description") or "")[:2000],
        "severity": LEVEL_TO_SEVERITY.get(level, "medium"),
        "confidence": LEVEL_TO_CONFIDENCE.get(level, 60),
        "event_types": list(event_types),
        "condition": {"kind": "sigma", "detection": detection},
        "recommended_action": "Review the matching event and its process tree.",
        "techniques": techniques,
        "references": [str(r) for r in (doc.get("references") or [])][:10],
        "falsepositives": [str(r) for r in (doc.get("falsepositives") or [])][:10],
    }
