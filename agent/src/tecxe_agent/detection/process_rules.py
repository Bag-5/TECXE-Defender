"""Deterministic local heuristics for process creation records.

Pure functions over plain dicts so the rules are trivially unit-tested and
never touch the OS. Each rule returns indicator names; ``suspicious`` is True
when any indicator fired.
"""

from __future__ import annotations

import re
from typing import Any

OFFICE_NAMES = frozenset(
    {
        "winword",
        "winword.exe",
        "excel",
        "excel.exe",
        "powerpoint",
        "powerpoint.exe",
        "outlook",
        "outlook.exe",
        "msaccess",
        "msaccess.exe",
        "mspub",
        "mspub.exe",
        "onenote",
        "onenote.exe",
    }
)

SHELL_CHILD_NAMES = frozenset(
    {
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
        "wscript",
        "wscript.exe",
        "cscript",
        "cscript.exe",
        "mshta",
        "mshta.exe",
    }
)

SCRIPT_HOSTS = frozenset(
    {
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
        "wscript",
        "wscript.exe",
        "cscript",
        "cscript.exe",
        "mshta",
        "mshta.exe",
    }
)

POWERSHELL_NAMES = frozenset({"powershell", "powershell.exe", "pwsh", "pwsh.exe"})

LOLBIN_NAMES = frozenset(
    {
        "certutil",
        "certutil.exe",
        "bitsadmin",
        "bitsadmin.exe",
        "mshta",
        "mshta.exe",
        "regsvr32",
        "regsvr32.exe",
        "wmic",
        "wmic.exe",
        "rundll32",
        "rundll32.exe",
        "msbuild",
        "msbuild.exe",
        "installutil",
        "installutil.exe",
    }
)

_LOLBIN_ARG_HINTS: dict[str, tuple[str, ...]] = {
    "certutil": ("-urlcache", "/urlcache", "-decode", "-encode", "http://", "https://", "-ping"),
    "bitsadmin": ("/transfer", "/addfile", "http://", "https://"),
    "mshta": ("http://", "https://", "javascript:", "vbscript:", ".hta"),
    "regsvr32": ("scrobj.dll", "/i:http", "/i:https", "http://", "https://"),
    "wmic": ("process call create", "/node:", "shadowcopy", "http://", "https://"),
    "rundll32": ("javascript:", "http://", "https://", "\\\\", "shell32.dll"),
    "msbuild": (".proj", "/p:", "http://", "https://"),
    "installutil": ("/logfile", "/u ", ".exe", "http://", "https://"),
}

_GENERIC_LOLBIN_ARGS = (
    "http://",
    "https://",
    "\\\\",
    "-enc",
    "-encodedcommand",
    "/transfer",
    "urlcache",
    "javascript:",
    "scrobj",
    "frombase64",
    "downloadstring",
    "invoke-webrequest",
    "windowstyle hidden",
)

_USER_WRITABLE_SEGMENTS = frozenset({"appdata", "temp", "downloads", "programdata"})

_ENCODED_FLAG_EXACT = frozenset({"-e", "-enc", "-encodedcommand", "-ec", "/e", "/enc"})
_ENCODED_FLAG_PREFIXES = ("-enc", "-encodedcommand", "/enc")

_DOWNLOAD_PATTERNS = (
    "downloadstring",
    "downloadfile",
    "downloaddata",
    "invoke-webrequest",
    "start-bitstransfer",
    "net.webclient",
)

_HIDDEN_PATTERNS = (
    re.compile(r"(?:^|\s)-w\s+hidden\b", re.IGNORECASE),
    re.compile(r"(?:^|\s)-windowstyle\s+hidden\b", re.IGNORECASE),
    re.compile(r"(?:^|\s)-window\s+hidden\b", re.IGNORECASE),
    re.compile(r"(?:^|\s)/window:hidden\b", re.IGNORECASE),
)

_UAC_KEYWORDS = ("fodhelper", "computerdefaults", "sdclt", "eventvwr")


def _basename(value: Any) -> str:
    if not value:
        return ""
    text = str(value).strip().strip('"').replace("/", "\\")
    return text.rsplit("\\", 1)[-1].lower()


def _normalize(record: dict[str, Any]) -> dict[str, str]:
    name = str(record.get("name") or "").strip().lower()
    if not name and record.get("exe"):
        name = _basename(record.get("exe"))
    exe = str(record.get("exe") or "").strip().lower()
    parent_name = str(record.get("parent_name") or "").strip().lower()
    parent_exe = str(record.get("parent_exe") or "").strip().lower()
    cmdline_raw = record.get("cmdline") or ""
    if isinstance(cmdline_raw, (list, tuple)):
        cmdline = " ".join(str(x) for x in cmdline_raw)
    else:
        cmdline = str(cmdline_raw)
    return {
        "name": name,
        "stem": name[:-4] if name.endswith(".exe") else name,
        "exe": exe,
        "parent_name": parent_name,
        "parent_stem": parent_name[:-4] if parent_name.endswith(".exe") else parent_name,
        "parent_exe": parent_exe,
        "cmdline": cmdline,
        "cmdline_lower": cmdline.lower(),
    }


def _office_spawns_shell(r: dict[str, str]) -> bool:
    parent_bases = {
        r["parent_name"],
        r["parent_stem"],
        _basename(r["parent_exe"]) if r["parent_exe"] else "",
    }
    if not (parent_bases & OFFICE_NAMES):
        return False
    child_bases = {r["name"], r["stem"], _basename(r["exe"]) if r["exe"] else ""}
    return bool(child_bases & SHELL_CHILD_NAMES)


def _script_engine_encoded(r: dict[str, str]) -> bool:
    if r["name"] not in POWERSHELL_NAMES and _basename(r["exe"]) not in POWERSHELL_NAMES:
        return False
    tokens = r["cmdline_lower"].split()
    for idx, token in enumerate(tokens):
        # Normalize "--encodedcommand" style tokens as well.
        cleaned = token.lstrip("-/")
        flag = ("-" + cleaned) if token.startswith("-") else ("/" + cleaned if token.startswith("/") else token)
        if flag == "-encoding" or cleaned == "encoding":
            continue
        if flag in _ENCODED_FLAG_EXACT:
            if cleaned == "e" and idx + 1 >= len(tokens):
                continue
            return True
        if any(flag.startswith(prefix) for prefix in _ENCODED_FLAG_PREFIXES):
            if flag == "-encoding":
                continue
            return True
    return False


def _execution_from_user_writable(r: dict[str, str]) -> bool:
    exe = r["exe"]
    if not exe:
        return False
    segments = [seg for seg in exe.replace("/", "\\").split("\\") if seg]
    # The executable filename itself is the last segment; check directories only.
    directories = set(segments[:-1])
    if directories & _USER_WRITABLE_SEGMENTS:
        return True
    if "public" in directories and "users" in directories:
        return True
    return False


def _lolbin(r: dict[str, str]) -> bool:
    base = r["name"] or _basename(r["exe"])
    if base not in LOLBIN_NAMES:
        return False
    cmd = r["cmdline_lower"]
    if not cmd.strip():
        return False
    stem = base[:-4] if base.endswith(".exe") else base
    for hint in _LOLBIN_ARG_HINTS.get(stem, ()):
        if hint in cmd:
            return True
    # Arguments themselves contain a high-signal download/encode token.
    return any(token in cmd for token in _GENERIC_LOLBIN_ARGS)


def _lolbin_download(r: dict[str, str]) -> bool:
    base = r["name"] or _basename(r["exe"])
    stem = base[:-4] if base.endswith(".exe") else base
    cmd = r["cmdline_lower"]
    if stem == "certutil" and ("-urlcache" in cmd or "/urlcache" in cmd):
        return True
    if stem == "bitsadmin" and "/transfer" in cmd:
        return True
    if stem in {"powershell", "pwsh"} and any(p in cmd for p in _DOWNLOAD_PATTERNS):
        return True
    if stem in {"powershell", "pwsh"} and ("iwr " in cmd or cmd.rstrip().endswith("iwr")):
        return True
    return False


def _hidden_window_script(r: dict[str, str]) -> bool:
    base = r["name"] or _basename(r["exe"])
    if base not in SCRIPT_HOSTS and _basename(r["exe"]) not in SCRIPT_HOSTS:
        return False
    cmd = r["cmdline_lower"]
    return any(pattern.search(cmd) for pattern in _HIDDEN_PATTERNS)


def _uac_bypass(r: dict[str, str]) -> bool:
    cmd = r["cmdline_lower"]
    return any(keyword in cmd for keyword in _UAC_KEYWORDS)


_RULES = (
    ("office_spawns_shell", _office_spawns_shell),
    ("script_engine_encoded_command", _script_engine_encoded),
    ("execution_from_temp_user_writable", _execution_from_user_writable),
    ("living_off_land_binary", _lolbin),
    ("lolbin_download", _lolbin_download),
    ("hidden_window_script", _hidden_window_script),
    ("uac_bypass_keywords", _uac_bypass),
)


def evaluate_process(record: dict[str, Any] | None) -> dict[str, Any]:
    """Evaluate all local process rules against one process record.

    Returns ``{"indicators": [...], "suspicious": bool}``. Missing fields are
    treated as empty; malformed records never raise.
    """
    if not isinstance(record, dict):
        return {"indicators": [], "suspicious": False}
    try:
        normalized = _normalize(record)
    except Exception:
        return {"indicators": [], "suspicious": False}
    indicators: list[str] = []
    for name, rule in _RULES:
        try:
            if rule(normalized):
                indicators.append(name)
        except Exception:
            continue
    return {"indicators": indicators, "suspicious": bool(indicators)}
