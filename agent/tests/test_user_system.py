from __future__ import annotations

from tecxe_agent.platforms.windows.user_system import (
    autorun_indicators,
    diff_autoruns,
    parse_local_group_members,
    parse_net_user,
    parse_schtasks_csv,
    parse_wevtutil_xml,
    scheduled_task_indicators,
)

SCHTASKS_CSV = (
    '"HostName","TaskName","Next Run Time","Status","Logon Mode","Last Run Time","Last Result","Author","Task To Run","Start In","Comment","Scheduled Task State","Idle Time","Power Management","Run As User","Delete Task If Not Resumed After","Schedule","Schedule Type","Start Time","Start Date","End Date","Days","Months","Repeat: Every","Repeat: Until: Time","Repeat: Until: Duration","Repeat: If Running","Created By","Version"\r\n'
    '"DESKTOP-1","\\Microsoft\\Windows\\Defrag\\ScheduledDefrag","2026-12-17 03:00:00","Ready","Interactive/Background","N/A","0","Microsoft","%windir%\\system32\\defrag.exe -c -h -o -$","N/A","N/A","Enabled","Disabled","Full Power","SYSTEM","Disabled","N/A","One Time Only","03:00:00","N/A","N/A","N/A","N/A","Disabled","Disabled","Disabled","Disabled","Microsoft","1.0"\r\n'
    '"DESKTOP-1","\\EvilTask","N/A","Ready","Interactive/Background","N/A","0","alice",'
    '"powershell.exe -w hidden -enc AAAA","N/A","N/A","Enabled","Disabled","Full Power","alice","Disabled",'
    '"Daily","Daily","01:00:00","2026-12-16","N/A","1","1","Disabled","Disabled","Disabled","Disabled","alice","1.0"\r\n'
)

WEVTUTIL_XML = """<Events>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4625</EventID>
    <TimeCreated SystemTime="2026-12-16T10:11:12.1234567Z"/>
    <EventRecordID>9001</EventRecordID>
  </System>
  <EventData>
    <Data Name="TargetUserName">alice</Data>
    <Data Name="TargetDomainName">DESKTOP-1</Data>
    <Data Name="LogonType">3</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4672</EventID>
    <TimeCreated SystemTime="2026-12-16T10:12:00.0000000Z"/>
    <EventRecordID>9002</EventRecordID>
  </System>
  <EventData>
    <Data Name="SubjectUserName">SYSTEM</Data>
    <Data Name="SubjectDomainName">NT AUTHORITY</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4732</EventID>
    <TimeCreated SystemTime="2026-12-16T10:13:00.0000000Z"/>
    <EventRecordID>9003</EventRecordID>
  </System>
  <EventData>
    <Data Name="TargetUserName">Administrators</Data>
    <Data Name="TargetDomainName">Builtin</Data>
    <Data Name="MemberName">DESKTOP-1\\bob</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>9999</EventID>
    <TimeCreated SystemTime="2026-12-16T10:14:00.0000000Z"/>
    <EventRecordID>9004</EventRecordID>
  </System>
  <EventData><Data Name="Ignored">x</Data></EventData>
</Event>
</Events>"""

NET_USER_TEXT = """
User accounts for \\\\DESKTOP-1

-------------------------------------------------------------------------------
Administrator            alice                    bob
DefaultAccount           Guest                    WDAGUtilityAccount
The command completed successfully.
"""

NET_LOCALGROUP_TEXT = """
Alias name     administrators
Comment        Administrators have complete and unrestricted access to the computer/domain

Members

-------------------------------------------------------------------------------
Administrator
alice
DESKTOP-1\\bob
The command completed successfully.
"""


def test_parse_schtasks_csv():
    tasks = parse_schtasks_csv(SCHTASKS_CSV)
    assert len(tasks) == 2
    first = tasks[0]
    assert first["task_name"] == r"\Microsoft\Windows\Defrag\ScheduledDefrag"
    assert first["status"] == "Ready"
    assert first["schedule"] == "One Time Only"
    assert "defrag.exe" in first["command"]
    second = tasks[1]
    assert second["task_name"] == r"\EvilTask"
    assert second["schedule"] == "Daily"
    assert "powershell.exe" in second["command"]


def test_parse_schtasks_csv_empty_or_garbage():
    assert parse_schtasks_csv("") == []
    assert parse_schtasks_csv("not a csv header") == []
    assert parse_schtasks_csv('"OnlyHeader"\n') == []


def test_scheduled_task_indicators():
    assert "suspicious_task_command" in scheduled_task_indicators("powershell.exe -w hidden")
    assert "suspicious_task_path" in scheduled_task_indicators(r"C:\Users\a\AppData\Local\Temp\x.exe")
    assert scheduled_task_indicators(r"C:\Windows\System32\defrag.exe") == []


def test_parse_wevtutil_xml():
    events = parse_wevtutil_xml(WEVTUTIL_XML)
    assert [e["event_id"] for e in events] == [4625, 4672, 4732]
    failed = events[0]
    assert failed["record_id"] == "9001"
    assert failed["event_type"] == "account.login_failed"
    assert failed["payload"]["username"] == "alice"
    assert failed["payload"]["domain"] == "DESKTOP-1"
    assert failed["payload"]["logon_type"] == 3
    assert failed["payload"]["time_created"].startswith("2026-12-16T10:11:12")

    priv = events[1]
    assert priv["event_type"] == "account.privilege_activity"
    assert priv["payload"]["username"] == "SYSTEM"
    assert priv["payload"]["domain"] == "NT AUTHORITY"

    group = events[2]
    assert group["event_type"] == "account.added_to_group"
    assert group["payload"]["group"] == "Administrators"
    assert group["payload"]["username"] == r"DESKTOP-1\bob"


def test_parse_wevtutil_xml_single_event_and_garbage():
    single = WEVTUTIL_XML.split("<Event ", 1)[1].split("</Event>", 1)[0]
    single_xml = "<Event " + single + "</Event>"
    events = parse_wevtutil_xml(single_xml)
    assert len(events) == 1 and events[0]["event_id"] == 4625
    # wevtutil /f:xml emits bare consecutive <Event> elements without an <Events> root.
    body = WEVTUTIL_XML.replace("<Events>", "").replace("</Events>", "").strip()
    bare_events = parse_wevtutil_xml(body)
    assert [e["record_id"] for e in bare_events] == ["9001", "9002", "9003"]
    assert parse_wevtutil_xml("not xml") == []
    assert parse_wevtutil_xml("") == []
    assert parse_wevtutil_xml("<Events><Event></Event></Events>") == []


def test_parse_net_user():
    assert parse_net_user(NET_USER_TEXT) == [
        "Administrator",
        "alice",
        "bob",
        "DefaultAccount",
        "Guest",
        "WDAGUtilityAccount",
    ]
    assert parse_net_user("") == []
    assert parse_net_user("The command completed successfully.") == []


def test_parse_local_group_members():
    assert parse_local_group_members(NET_LOCALGROUP_TEXT) == [
        "Administrator",
        "alice",
        r"DESKTOP-1\bob",
    ]
    assert parse_local_group_members("") == []


def test_autorun_indicators():
    assert autorun_indicators(r"C:\Users\a\AppData\Local\Temp\evil.exe") == ["suspicious_autorun_path"]
    assert autorun_indicators(r"C:\Users\a\Downloads\evil.exe") == ["suspicious_autorun_path"]
    assert autorun_indicators(r"C:\Windows\System32\SecurityHealthSystray.exe") == []
    assert autorun_indicators(None) == []


def test_diff_autoruns():
    def entry(name, value, hive="HKCU", key=r"Software\Microsoft\Windows\CurrentVersion\Run"):
        return {
            "hive": hive,
            "key": key,
            "name": name,
            "value": value,
            "indicators": autorun_indicators(value),
        }

    previous = {
        "HKCU\\Run\\Keep": entry("Keep", r"C:\Program Files\App\app.exe"),
        "HKCU\\Run\\Gone": entry("Gone", r"C:\Program Files\Old\old.exe"),
    }
    current = {
        "HKCU\\Run\\Keep": entry("Keep", r"C:\Program Files\App\app.exe"),
        "HKCU\\Run\\New": entry("New", r"C:\Users\a\AppData\Local\Temp\new.exe"),
    }
    changes = diff_autoruns(previous, current)
    by_name = {c["name"]: c for c in changes}
    assert set(by_name) == {"New", "Gone"}
    assert by_name["New"]["change"] == "added"
    assert by_name["New"]["indicators"] == ["suspicious_autorun_path"]
    assert by_name["Gone"]["change"] == "removed"
    assert diff_autoruns(previous, previous) == []
    assert diff_autoruns(None, None) == []
