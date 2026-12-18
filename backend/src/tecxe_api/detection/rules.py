"""Built-in deterministic detection rules.

Rule format mirrors `contracts/detections/rule.schema.json`:

    id, name, category, description, severity, confidence,
    event_types, condition, recommended_action, techniques

Condition kinds:
    {"kind": "indicator", "any": ["indicator_name", ...]}
        Fires when the event payload's `indicators` list contains any name.
    {"kind": "threshold", "event_type": "...", "group_by": "username",
     "count": N, "window_seconds": S}
        Fires when N matching events for the same group key occur within S seconds.

Severity and confidence are deliberately separate dimensions. Confidence is a
fixed deterministic score (0-100) reflecting how specific the rule signal is.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

RuleDict = dict[str, Any]


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    category: str
    description: str
    severity: str
    confidence: int
    event_types: tuple[str, ...]
    condition: RuleDict
    recommended_action: str
    techniques: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> RuleDict:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "description": self.description,
            "severity": self.severity,
            "confidence": self.confidence,
            "event_types": list(self.event_types),
            "condition": self.condition,
            "recommended_action": self.recommended_action,
            "techniques": list(self.techniques),
        }


RULES: tuple[Rule, ...] = (
    Rule(
        id="TD-PROC-001",
        name="Office application spawned a command interpreter",
        category="process",
        description=(
            "A Microsoft Office process started a shell or script host. This is a "
            "common execution chain for malicious macro documents."
        ),
        severity="high",
        confidence=82,
        event_types=("process.started",),
        condition={"kind": "indicator", "any": ["office_spawns_shell"]},
        recommended_action="Inspect the parent document, command line, and child process tree.",
        techniques=("T1204.002", "T1059"),
    ),
    Rule(
        id="TD-PROC-002",
        name="Encoded PowerShell command execution",
        category="process",
        description="A PowerShell process was started with an encoded command parameter.",
        severity="high",
        confidence=78,
        event_types=("process.started",),
        condition={"kind": "indicator", "any": ["script_engine_encoded_command"]},
        recommended_action="Decode the command line and review parent process and network activity.",
        techniques=("T1059.001", "T1027"),
    ),
    Rule(
        id="TD-PROC-003",
        name="Process executed from user-writable location",
        category="process",
        description="An executable ran from a Temp, AppData, Downloads, Public, or ProgramData path.",
        severity="medium",
        confidence=62,
        event_types=("process.started",),
        condition={"kind": "indicator", "any": ["execution_from_temp_user_writable"]},
        recommended_action="Verify the executable hash and origin; check for related file writes.",
        techniques=("T1204",),
    ),
    Rule(
        id="TD-PROC-004",
        name="Living-off-the-land binary with suspicious arguments",
        category="process",
        description="A signed system binary commonly abused for execution or download was invoked suspiciously.",
        severity="high",
        confidence=72,
        event_types=("process.started",),
        condition={"kind": "indicator", "any": ["living_off_land_binary"]},
        recommended_action="Review the full command line and correlated network connections.",
        techniques=("T1218", "T1047"),
    ),
    Rule(
        id="TD-PROC-005",
        name="Command-line file download activity",
        category="process",
        description="A built-in utility or PowerShell command line references remote content download.",
        severity="high",
        confidence=85,
        event_types=("process.started",),
        condition={"kind": "indicator", "any": ["lolbin_download"]},
        recommended_action="Identify downloaded URLs/files and check subsequent file creation events.",
        techniques=("T1105"),
    ),
    Rule(
        id="TD-PROC-006",
        name="Hidden-window script execution",
        category="process",
        description="A script host or PowerShell was launched with a hidden window style.",
        severity="medium",
        confidence=66,
        event_types=("process.started",),
        condition={"kind": "indicator", "any": ["hidden_window_script"]},
        recommended_action="Review the script content and command line for obfuscated activity.",
        techniques=("T1059", "T1564.003"),
    ),
    Rule(
        id="TD-PROC-007",
        name="Potential UAC bypass command pattern",
        category="process",
        description="A command line references a known auto-elevating Windows binary used in UAC bypasses.",
        severity="high",
        confidence=80,
        event_types=("process.started",),
        condition={"kind": "indicator", "any": ["uac_bypass_keywords"]},
        recommended_action="Inspect spawned child processes and registry changes from this process.",
        techniques=("T1548.002"),
    ),
    Rule(
        id="TD-PERSIST-001",
        name="Autorun entry points to user-writable path",
        category="system",
        description="A new Run/RunOnce registry autorun value references a Temp/AppData/Downloads path.",
        severity="high",
        confidence=74,
        event_types=("system.autorun_added",),
        condition={"kind": "indicator", "any": ["suspicious_autorun_path"]},
        recommended_action="Verify the referenced binary and remove the autorun if unauthorized.",
        techniques=("T1547.001",),
    ),
    Rule(
        id="TD-PERSIST-002",
        name="Scheduled task with suspicious command",
        category="system",
        description="A new scheduled task command references a temp path, PowerShell, or script host.",
        severity="medium",
        confidence=64,
        event_types=("system.scheduled_task_created",),
        condition={"kind": "indicator", "any": ["suspicious_task_command"]},
        recommended_action="Review the task action, triggers, and author.",
        techniques=("T1053.005",),
    ),
    Rule(
        id="TD-ACCT-001",
        name="Account added to privileged group",
        category="account",
        description="A Windows account was added to a security group such as Administrators.",
        severity="high",
        confidence=70,
        event_types=("account.added_to_group",),
        condition={"kind": "threshold", "event_type": "account.added_to_group", "group_by": "username", "count": 1, "window_seconds": 60},
        recommended_action="Confirm the change was authorised and review the actor account.",
        techniques=("T1098",),
    ),
    Rule(
        id="TD-ACCT-002",
        name="Repeated failed logins (possible brute force)",
        category="account",
        description="The same account recorded multiple failed logon attempts in a short window.",
        severity="high",
        confidence=76,
        event_types=("account.login_failed",),
        condition={"kind": "threshold", "event_type": "account.login_failed", "group_by": "username", "count": 5, "window_seconds": 300},
        recommended_action="Check the source host and whether a successful logon followed the failures.",
        techniques=("T1110",),
    ),
    Rule(
        id="TD-NET-001",
        name="User-writable process made non-standard outbound connection",
        category="network",
        description="An outbound connection used a non-standard remote port from a process in a user-writable path.",
        severity="medium",
        confidence=60,
        event_types=("network.connection_opened",),
        condition={"kind": "indicator", "any": ["process_in_user_writable_path", "non_standard_remote_port"]},
        recommended_action="Identify the remote endpoint and inspect the process command line.",
        techniques=("T1071",),
    ),
)

RULES_BY_ID: dict[str, Rule] = {rule.id: rule for rule in RULES}


def get_rule(rule_id: str) -> Rule | None:
    return RULES_BY_ID.get(rule_id)


def indicators_from_payload(payload: dict[str, Any]) -> set[str]:
    raw = payload.get("indicators")
    if not isinstance(raw, list):
        return set()
    return {str(item) for item in raw if isinstance(item, (str, int))}


def condition_matches_event(rule: Rule, event_type: str, payload: dict[str, Any]) -> bool:
    condition = rule.condition
    kind = condition.get("kind")
    if kind == "indicator":
        if event_type not in rule.event_types:
            return False
        inds = indicators_from_payload(payload)
        return any(name in inds for name in condition.get("any", []))
    if kind == "threshold":
        return event_type == condition.get("event_type")
    return False
