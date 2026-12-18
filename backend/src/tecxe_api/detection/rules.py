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
        techniques=("T1105",),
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
        techniques=("T1548.002",),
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
    # ---- Phase 37: agent self-protection
    Rule(
        id="TD-AGENT-001",
        name="Agent tampering detected",
        category="agent",
        description="The endpoint agent reported modified program files or an externally edited configuration.",
        severity="critical",
        confidence=88,
        event_types=("agent.integrity_violation",),
        condition={"kind": "indicator", "any": ["agent_tamper"]},
        recommended_action="Verify who changed the agent, reinstall it from a trusted package, and review host activity.",
        techniques=("T1562.001",),
    ),
    Rule(
        id="TD-AGENT-002",
        name="Agent stopped reporting",
        category="agent",
        description="The agent has not sent a heartbeat for longer than the allowed gap. It may have been stopped or blocked.",
        severity="high",
        confidence=60,
        event_types=("agent.heartbeat_gap",),
        condition={"kind": "indicator", "any": ["agent_silent"]},
        recommended_action="Check whether the host is powered on and whether the agent service was stopped.",
        techniques=("T1562.001",),
    ),
    Rule(
        id="TD-AGENT-003",
        name="Agent blocked a process locally",
        category="agent",
        description="Offline local enforcement terminated a process under the endpoint policy.",
        severity="high",
        confidence=80,
        event_types=("agent.local_enforcement",),
        condition={"kind": "event_type"},
        recommended_action="Review the blocked process and confirm the block was correct.",
        techniques=(),
    ),
    # ---- Phase 39/42 telemetry rules
    Rule(
        id="TD-PROC-008",
        name="Suspicious PowerShell script block",
        category="process",
        description="PowerShell logged a script block containing download, decode or in-memory execution patterns.",
        severity="high",
        confidence=74,
        event_types=("process.script_block",),
        condition={"kind": "indicator", "any": ["suspicious_script_block"]},
        recommended_action="Review the full script block and the process that ran it.",
        techniques=("T1059.001", "T1027"),
    ),
    Rule(
        id="TD-FIM-001",
        name="Critical system file changed",
        category="file",
        description="A monitored critical file (hosts, sudoers, SSH keys, startup items...) was created, modified or deleted.",
        severity="medium",
        confidence=65,
        event_types=("file.integrity_changed",),
        condition={"kind": "indicator", "any": ["critical_file_changed"]},
        recommended_action="Confirm the change was authorized; compare the before and after hashes.",
        techniques=("T1565.001", "T1098.004"),
    ),
    # ---- Phase 49: behavioral anomalies
    Rule(
        id="TD-ANOM-001",
        name="Process never seen before on this host",
        category="process",
        description="An executable ran that this host has not run during its baseline period.",
        severity="low",
        confidence=40,
        event_types=("process.started",),
        condition={"kind": "indicator", "any": ["rare_process_for_host"]},
        recommended_action="Check whether new software was installed; review signer and path.",
        techniques=("T1204",),
    ),
    Rule(
        id="TD-ANOM-002",
        name="New outbound destination for this host",
        category="network",
        description="The host connected to a public address it has not contacted during its baseline period.",
        severity="low",
        confidence=35,
        event_types=("network.connection_opened",),
        condition={"kind": "indicator", "any": ["new_outbound_destination"]},
        recommended_action="Check the destination's reputation and the connecting process.",
        techniques=("T1071",),
    ),
    Rule(
        id="TD-ANOM-003",
        name="Login at an unusual hour",
        category="account",
        description="A user logged in at an hour of day not seen for that user during the baseline period.",
        severity="low",
        confidence=40,
        event_types=("account.login_success",),
        condition={"kind": "indicator", "any": ["unusual_login_hour"]},
        recommended_action="Confirm the login with the user.",
        techniques=("T1078",),
    ),
    # ---- Phase 55: threat intel matches
    Rule(
        id="TD-IOC-001",
        name="Known malicious file hash",
        category="file",
        description="A file or process hash matched an active threat intelligence indicator.",
        severity="critical",
        confidence=90,
        event_types=("process.started", "file.created", "file.modified", "file.integrity_changed", "process.image_loaded"),
        condition={"kind": "indicator", "any": ["ioc_hash_match"]},
        recommended_action="Quarantine the file, terminate related processes, and scope other hosts for the hash.",
        techniques=("T1204",),
    ),
    Rule(
        id="TD-IOC-002",
        name="Connection to known malicious infrastructure",
        category="network",
        description="An IP address, domain or URL matched an active threat intelligence indicator.",
        severity="high",
        confidence=80,
        event_types=("network.connection_opened", "network.dns_query", "process.started"),
        condition={"kind": "indicator", "any": ["ioc_network_match"]},
        recommended_action="Identify the process, consider isolating the host, and block the indicator.",
        techniques=("T1071",),
    ),
    # ---- Phase 46: YARA
    Rule(
        id="TD-YARA-001",
        name="YARA rule matched an executable",
        category="file",
        description="The agent's YARA scanner matched a newly started or written executable.",
        severity="high",
        confidence=80,
        event_types=("process.started", "file.created", "file.modified"),
        condition={"kind": "indicator", "any": ["yara_match"]},
        recommended_action="Review the matched rule names, then quarantine the file if confirmed.",
        techniques=("T1204",),
    ),
    # ---- Phase 48: multi-stage correlation
    Rule(
        id="TD-SEQ-001",
        name="Brute force followed by successful login",
        category="account",
        description="Several failed logins for an account were followed by a success within 15 minutes, on any host.",
        severity="high",
        confidence=82,
        event_types=("account.login_success",),
        condition={
            "kind": "sequence",
            "scope": "global",
            "group_by": "username",
            "window_seconds": 900,
            "steps": [
                {"event_type": "account.login_failed", "min_count": 5},
                {"event_type": "account.login_success"},
            ],
        },
        recommended_action="Reset the account's password, review where it logged in from, and check for persistence.",
        techniques=("T1110", "T1078"),
    ),
    Rule(
        id="TD-SEQ-002",
        name="Download then persistence on the same host",
        category="system",
        description="A command-line download was followed by a new autorun, service or scheduled task within 30 minutes.",
        severity="critical",
        confidence=85,
        event_types=("system.autorun_added", "system.service_created", "system.scheduled_task_created"),
        condition={
            "kind": "sequence",
            "scope": "endpoint",
            "window_seconds": 1800,
            "steps": [
                {"event_type": "process.started", "where": {"indicators|contains": "lolbin_download"}},
                {"event_type": "*"},
            ],
        },
        recommended_action="Isolate the host, remove the persistence entry, and quarantine the downloaded file.",
        techniques=("T1105", "T1547", "T1053"),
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


def rule_from_dict(data: RuleDict) -> Rule:
    return Rule(
        id=str(data["id"]),
        name=str(data.get("name") or data["id"]),
        category=str(data.get("category") or "process"),
        description=str(data.get("description") or ""),
        severity=str(data.get("severity") or "medium"),
        confidence=int(data.get("confidence") or 50),
        event_types=tuple(data.get("event_types") or ()),
        condition=dict(data.get("condition") or {}),
        recommended_action=str(data.get("recommended_action") or ""),
        techniques=tuple(data.get("techniques") or ()),
    )


def condition_matches_event(rule: Rule, event_type: str, payload: dict[str, Any]) -> bool:
    condition = rule.condition
    kind = condition.get("kind")
    if kind == "event_type":
        return event_type in rule.event_types
    if kind == "sigma":
        if event_type not in rule.event_types:
            return False
        from tecxe_api.detection.sigma import SigmaError, sigma_matches

        try:
            return sigma_matches(condition.get("detection") or {}, _sigma_view(payload))
        except SigmaError:
            return False
    if kind == "indicator":
        if event_type not in rule.event_types:
            return False
        inds = indicators_from_payload(payload)
        return any(name in inds for name in condition.get("any", []))
    if kind == "threshold":
        return event_type == condition.get("event_type")
    return False


def _sigma_view(payload: dict[str, Any]) -> dict[str, Any]:
    """Flatten list fields (e.g. indicators) to strings so Sigma modifiers apply."""
    view = dict(payload)
    for key, value in payload.items():
        if isinstance(value, list):
            view[key] = " ".join(str(v) for v in value)
    return view
