"""Phase 47: MITRE ATT&CK (Enterprise) tactic mapping for rule coverage.

Only the techniques TECXE rules reference, plus common ones for the coverage
view, are listed. Sub-techniques inherit their parent's tactics.
"""

from __future__ import annotations

TACTICS: tuple[tuple[str, str], ...] = (
    ("TA0001", "Initial Access"),
    ("TA0002", "Execution"),
    ("TA0003", "Persistence"),
    ("TA0004", "Privilege Escalation"),
    ("TA0005", "Defense Evasion"),
    ("TA0006", "Credential Access"),
    ("TA0007", "Discovery"),
    ("TA0008", "Lateral Movement"),
    ("TA0009", "Collection"),
    ("TA0011", "Command and Control"),
    ("TA0010", "Exfiltration"),
    ("TA0040", "Impact"),
)

# technique -> (name, tactic ids)
TECHNIQUES: dict[str, tuple[str, tuple[str, ...]]] = {
    "T1059": ("Command and Scripting Interpreter", ("TA0002",)),
    "T1204": ("User Execution", ("TA0002",)),
    "T1047": ("Windows Management Instrumentation", ("TA0002",)),
    "T1053": ("Scheduled Task/Job", ("TA0002", "TA0003", "TA0004")),
    "T1547": ("Boot or Logon Autostart Execution", ("TA0003", "TA0004")),
    "T1543": ("Create or Modify System Process", ("TA0003", "TA0004")),
    "T1098": ("Account Manipulation", ("TA0003", "TA0004")),
    "T1136": ("Create Account", ("TA0003",)),
    "T1548": ("Abuse Elevation Control Mechanism", ("TA0004", "TA0005")),
    "T1027": ("Obfuscated Files or Information", ("TA0005",)),
    "T1218": ("System Binary Proxy Execution", ("TA0005",)),
    "T1564": ("Hide Artifacts", ("TA0005",)),
    "T1562": ("Impair Defenses", ("TA0005",)),
    "T1070": ("Indicator Removal", ("TA0005",)),
    "T1110": ("Brute Force", ("TA0006",)),
    "T1003": ("OS Credential Dumping", ("TA0006",)),
    "T1082": ("System Information Discovery", ("TA0007",)),
    "T1087": ("Account Discovery", ("TA0007",)),
    "T1021": ("Remote Services", ("TA0008",)),
    "T1570": ("Lateral Tool Transfer", ("TA0008",)),
    "T1005": ("Data from Local System", ("TA0009",)),
    "T1071": ("Application Layer Protocol", ("TA0011",)),
    "T1105": ("Ingress Tool Transfer", ("TA0011",)),
    "T1568": ("Dynamic Resolution", ("TA0011",)),
    "T1041": ("Exfiltration Over C2 Channel", ("TA0010",)),
    "T1486": ("Data Encrypted for Impact", ("TA0040",)),
    "T1490": ("Inhibit System Recovery", ("TA0040",)),
    "T1565": ("Data Manipulation", ("TA0040",)),
    "T1078": ("Valid Accounts", ("TA0001", "TA0003", "TA0004", "TA0005")),
    "T1566": ("Phishing", ("TA0001",)),
    "T1190": ("Exploit Public-Facing Application", ("TA0001",)),
}


def technique_info(technique_id: str) -> tuple[str, tuple[str, ...]]:
    tid = technique_id.upper()
    if tid in TECHNIQUES:
        return TECHNIQUES[tid]
    parent = tid.split(".")[0]
    name, tactics = TECHNIQUES.get(parent, (parent, ()))
    return (f"{name} ({tid})" if parent != tid else name, tactics)
