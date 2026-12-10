"""Two things a server-level plan rests on: whether a fix ends in a reboot, and which servers an
application really has (the report's label, or the application's own uploaded inventory)."""
from __future__ import annotations

import io
import types
from datetime import datetime

import pandas as pd
import pytest

import settings
from memory.knowledge_base import KnowledgeBase
from tools import app_inventory, grouping, reboot
from tools.environment import DEV, PROD
from tools.saudi_calendar import SaudiCalendar
from ui import app_scope
from workflows import email_report as mail, schedule

NOW = datetime.fromisoformat("2026-11-18T18:00+03:00")
APP = "Cache-DB"
TABLE = "Package\tInstalled Version\tRequired Version\n"
KERNEL = "Red Hat Update for kernel (RHSA-2026:1001)"
VIM = "Red Hat Update for vim security (RHSA-2026:4004)"
VIRT = "Red Hat Update for virt:rhel (RHSA-2026:5005)"
TOMCAT = "Apache Tomcat 9.0 Information Disclosure Vulnerability"
OFFICE = "Microsoft Office Remote Code Execution Vulnerability"


def finding(server, title, results="", solution="", environment=PROD, application=APP, topic="OS Issue"):
    return {"Applications": application, "Device Name": server, "Environment": environment, "Env Source": "Server list",
            "Title": title, "Topic": topic, "Severity": "High", "SLA Status": "Breached", "Ageing in Days": 50,
            "Results": results, "Solution": solution, "Description": "", "Operating System": "Red Hat Enterprise Linux 8.10",
            "OS Family": "RHEL 8"}


@pytest.fixture()
def vulns() -> pd.DataFrame:
    return pd.DataFrame([
        finding("10.0.1.1", KERNEL, TABLE + "kernel\t4.18.0-553.5\t4.18.0-553.9"),
        finding("10.0.1.1", VIM, TABLE + "vim-common\t8.0.1763-32\t8.0.1763-34"),
        finding("10.0.1.2", VIM, TABLE + "vim-common\t8.0.1763-32\t8.0.1763-34"),
        finding("10.0.1.2", TOMCAT, topic="Application Issue"),
        finding("10.0.1.3", VIRT, TABLE + "qemu-kvm\t6.2.0-1\t6.2.0-9\nglibc-common\t2.28-251.48\t2.28-251.53"),
        finding("10.0.0.1", OFFICE, solution="Install the update.<BR>Restart the computer for the changes to take effect.",
                environment=DEV, topic="Application Issue"),
        finding("10.0.0.2", TOMCAT, environment=DEV, topic="Application Issue"),
    ])


def check(server, control, evidence="", remediation="", os_family="Linux", environment=PROD):
    return {"Applications": APP, "Device Name": server, "Environment": environment, "Env Source": "Server list",
            "Control Description": control, "Criticality": "High", "OS Family": os_family, "Days Failing": 30,
            "Qualys Control ID": "1", "Remediation": remediation, "Posture Evidence": evidence}


TMP_PARTITION = "Status of the '/tmp partition' setting in the '/etc/fstab' file"
SELINUX = "Status of SELinux, using getenforce utility"
SSH = "Status of the 'PermitRootLogin' setting in the 'sshd_config' file"


# ---- the reboot flag -----------------------------------------------------------------------------------
@pytest.mark.parametrize("text, expected", [
    ("Restart the computer for the changes to take effect.", True),
    ("Each of these issues has required a patch and a reboot on affected hosts.", True),
    ("The system must be rebooted for this update to take effect.", True),
    ("Applying this workaround does not require a Jenkins restart.", False),
    ("Restart the service after the upgrade.", False),
    ("Restart gdm for these settings to take effect.", False),
    ("Status of the 'No auto-restart with logged on users for scheduled automatic updates' setting", False),
    ("No reboot is required after the change.", False),
    ("An attacker can cause the daemon to crash and restart.", False),
    (None, False),
])
def test_report_text_that_says_reboot_and_text_that_only_mentions_it(text, expected):
    assert reboot.says_reboot(text) is expected


def test_vulnerability_flag_reads_the_title_the_packages_the_text_and_stored_answers(vulns):
    flags = reboot.flag_vulnerabilities(vulns, ai_host={TOMCAT}).assign(Title=vulns["Title"], Server=vulns["Device Name"])
    by = {(row.Server, row.Title): (row.Reboot, row[1]) for row in flags.itertuples(index=False)}
    assert by[("10.0.1.1", KERNEL)] == ("Yes", reboot.KIND_REASON["kernel"])
    assert by[("10.0.1.1", VIM)] == ("No", "")                                  # a service restart at most
    assert by[("10.0.1.3", VIRT)] == ("Yes", reboot.CORE_REASON.format(name="glibc"))   # the scan result lists glibc
    assert by[("10.0.0.1", OFFICE)] == ("Yes", reboot.TEXT_REASON)              # the solution says so in words
    assert by[("10.0.1.2", TOMCAT)] == ("Yes", reboot.AI_REASON)                # a stored answer says host reboot
    plain = reboot.flag_vulnerabilities(vulns)
    assert plain.loc[vulns["Title"] == TOMCAT, "Reboot"].tolist() == ["No", "No"]
    assert reboot.title_reason("Microsoft Windows Server Security Update for October 2026") == reboot.KIND_REASON["windows"]
    assert reboot.title_reason("Red Hat Update for glibc (RHSA-2026:3003)") == reboot.CORE_REASON.format(name="glibc")
    assert reboot.result_reason("KB5043051 is not installed") == ""             # not a package table


@pytest.mark.parametrize("control, evidence, remediation, os_family, expected", [
    (TMP_PARTITION, "", "", "Linux", reboot.MBSS_REASONS["partition"]),
    ("Status of the 'noexec' option for '/tmp' partition using 'mount' command", "", "", "Linux", ""),   # a remount
    (SELINUX, "The following value indicates the status: Disabled", "", "Linux", reboot.MBSS_REASONS["selinux"]),
    (SELINUX, "The following value indicates the status: Permissive", "", "Linux", ""),   # setenforce, no reboot
    (SSH, "", "Edit sshd_config and reload sshd.", "Linux", ""),
    (SSH, "", "Edit the file, then reboot the system.", "Linux", reboot.TEXT_REASON),
    ("Status of the 'SMB v1' protocol for LanManServer services on Windows", "", "", "Windows",
     reboot.MBSS_REASONS["windows"]),
    ("Status of the 'Allow Telemetry' setting", "", "", "Windows", ""),
])
def test_mbss_flag(control, evidence, remediation, os_family, expected):
    assert reboot.control_reason(control, remediation, evidence, os_family) == expected
    flags = reboot.flag_mbss(pd.DataFrame([check("10.0.1.1", control, evidence, remediation, os_family)]))
    assert flags["Reboot"].tolist() == ["Yes" if expected else "No"] and flags["Reboot Reason"].tolist() == [expected]


def test_one_flag_per_server_with_its_reasons(vulns):
    mbss = pd.DataFrame([check("10.0.1.2", TMP_PARTITION), check("10.0.1.2", SSH), check("10.0.1.1", SSH)])
    flags = reboot.server_flags(vulns, mbss).set_index("Device Name")
    assert set(flags.index) == {"10.0.1.1", "10.0.1.2", "10.0.1.3", "10.0.0.1"}        # 10.0.0.2 needs none
    assert flags.loc["10.0.1.1", ["Reboot because", "Reboot from"]].tolist() == ["Kernel update", "Vulnerabilities"]
    assert flags.loc["10.0.1.2", "Reboot from"] == "MBSS"
    assert flags.loc["10.0.1.2", "Reboot because"] == "A separate partition has to be created"
    table = grouping.server_table(vulns, mbss, pd.DataFrame()).set_index("Server")
    assert table["Reboot"].to_dict() == {"10.0.1.1": "Yes", "10.0.1.2": "Yes", "10.0.1.3": "Yes", "10.0.0.1": "Yes",
                                         "10.0.0.2": "No"}
    grouped = grouping.with_groups(vulns)
    assert grouped.loc[grouped["Title"] == VIRT, grouping.RESTART].tolist() == [grouping.HOST]   # glibc inside
    assert grouped.loc[grouped["Title"] == VIM, grouping.RESTART].tolist() == [grouping.SERVICE] * 2
    families = grouping.mbss_groups(mbss).set_index("Group")
    assert families.loc["File systems and mount options", "Servers to reboot"] == 1
    assert families.loc["SSH server settings", "Servers to reboot"] == 0


def test_stored_answers_that_say_host_reboot_are_found(tmp_path):
    kb = KnowledgeBase(tmp_path / "kb.sqlite")
    kb.save_recommendation("vulnerability", TOMCAT, "RHEL 8", APP, {"restart_required": "host"}, "m")
    kb.save_recommendation("vulnerability", VIM, "RHEL 8", APP, {"restart_required": "service"}, "m")
    disliked = kb.save_recommendation("mbss", f"1: {SSH}", "Linux", APP, {"restart_required": "host"}, "m")
    assert kb.host_restart_keys() == {"vulnerability": {TOMCAT}, "mbss": {f"1: {SSH}"}}
    kb.set_feedback(disliked, "dislike")
    assert kb.host_restart_keys() == {"vulnerability": {TOMCAT}}                # a disliked answer is not a signal


# ---- planning only the servers that reboot ---------------------------------------------------------------
def test_schedule_can_take_only_the_servers_that_need_a_reboot(vulns):
    policies = settings.load_policies()
    calendar = SaudiCalendar(policies)
    empty = pd.DataFrame()
    rebooting = {"10.0.1.1", "10.0.1.3", "10.0.0.1"}
    assert reboot.servers_needing_reboot(vulns, empty) == rebooting
    only, _, _ = schedule.choose_servers(vulns, empty, empty, "reboot")
    assert set(only["Device Name"]) == rebooting and len(only) == 4            # every finding of those servers
    rest, _, _ = schedule.choose_servers(vulns, empty, empty, "no_reboot")
    assert set(rest["Device Name"]) == {"10.0.1.2", "10.0.0.2"}
    assert schedule.choose_servers(vulns, empty, empty, "all")[0] is vulns
    assert schedule.pending_servers(vulns, empty, empty) == rebooting | {"10.0.1.2", "10.0.0.2"}

    context, _, plan = schedule.recommended_plan(APP, vulns, empty, empty, calendar, policies, NOW, which="reboot")
    planned = {server for wave in plan["waves"] for server in wave["servers"]}
    assert planned == rebooting and context["reboots"] == {DEV: 1, PROD: 2}
    assert all(wave["downtime_expected"] for wave in plan["waves"])
    context, _, plan = schedule.recommended_plan(APP, vulns, empty, empty, calendar, policies, NOW, which="no_reboot")
    assert context["reboots"] == {DEV: 0, PROD: 0} and not any(wave["downtime_expected"] for wave in plan["waves"])
    assert not any("Host restart" in item for wave in plan["waves"] for item in wave["work_items"])

    context, _, plan = schedule.recommended_plan(APP, vulns, empty, empty, calendar, policies, NOW, which="reboot")
    section = mail.schedule_section(plan, context, policies, approved_by="an.engineer", approved_at=NOW,
                                    covers="only servers that need a reboot")
    assert "It covers only servers that need a reboot (3 server(s))." in section["status"]


# ---- reading an uploaded server list -----------------------------------------------------------------------
def test_an_uploaded_sheet_is_read_whatever_its_headers_are_called():
    sheet = pd.DataFrame({"Server Name": ["cache-prod-1", "cache-prod-2", "cache-dev-1", "broken", "cache-prod-1"],
                          "IP Address": ["192.0.2.10", "192.0.2.11 ", "192.0.2.50", "not an address", "192.0.2.10"],
                          "Env": ["PROD", "Production", "UAT", "prod", "prod"],
                          "Function": ["cache", "cache", "cache", "", ""], "Owner": ["a", "b", "c", "d", "e"]})
    servers, notes = app_inventory.parse_table(sheet)
    assert servers.columns.tolist() == ["IP", "Host name", "Environment", "Role"]
    assert servers["IP"].tolist() == ["192.0.2.10", "192.0.2.11", "192.0.2.50"]
    assert servers["Host name"].tolist() == ["cache-prod-1", "cache-prod-2", "cache-dev-1"]
    assert servers["Environment"].tolist() == [PROD, PROD, DEV] and servers["Role"].tolist() == ["cache"] * 3
    assert any("1 row(s) without a valid IPv4" in note for note in notes)
    assert any("1 repeated address" in note for note in notes)


def test_the_address_column_is_found_by_content_and_files_and_text_are_read():
    unnamed = pd.DataFrame({"A": ["web 1", "web 2"], "B": ["192.0.2.20", "192.0.2.21"], "C": ["Zone 3", "Zone 3"]})
    servers, _ = app_inventory.parse_table(unnamed)
    assert servers["IP"].tolist() == ["192.0.2.20", "192.0.2.21"]
    csv = "ip;hostname;environment\n192.0.2.30;h1;dev\n192.0.2.31;h2;somewhere\n".encode()
    servers, notes = app_inventory.parse_upload(csv, "list.csv")
    assert servers["Environment"].tolist() == [DEV, ""] and any("not recognised" in note for note in notes)
    workbook = io.BytesIO()
    pd.DataFrame({"IP": ["192.0.2.40"], "Hostname": ["x1"]}).to_excel(workbook, index=False)
    assert app_inventory.parse_upload(workbook.getvalue(), "Servers.XLSX")[0]["Host name"].tolist() == ["x1"]
    pasted, _ = app_inventory.parse_text("servers: 192.0.2.60, 192.0.2.61\nand again 192.0.2.60")
    assert pasted["IP"].tolist() == ["192.0.2.60", "192.0.2.61"]
    assert app_inventory.parse_upload(app_inventory.template(), "template.csv")[0]["Environment"].tolist() == [PROD, PROD, DEV]
    for bad in (lambda: app_inventory.parse_table(pd.DataFrame({"Name": ["a", "b"]})),
                lambda: app_inventory.parse_text("no addresses here"),
                lambda: app_inventory.parse_upload(b"\x00\x01", "list.xlsx")):
        with pytest.raises(app_inventory.InventoryError):
            bad()


# ---- the store ------------------------------------------------------------------------------------------------
def _servers(*addresses: str, environment: str = "") -> pd.DataFrame:
    return pd.DataFrame({"IP": list(addresses), "Host name": [f"h-{a.rsplit('.', 1)[1]}" for a in addresses],
                         "Environment": environment, "Role": ""})


def test_an_inventory_is_stored_replaced_and_removed(tmp_path):
    path = tmp_path / "reference" / "application_inventories.csv"
    app_inventory.save(APP, _servers("10.0.1.1", "10.0.9.9"), "owner.one", path=path)
    app_inventory.save("Other", _servers("10.0.5.5"), "admin", confirmed=True, path=path)
    app_inventory.save(APP, _servers("10.0.1.1", "10.0.1.2", "10.0.7.7"), "owner.one", waiting={"10.0.7.7"}, path=path)
    stored = app_inventory.load(path)
    assert stored.columns.tolist() == app_inventory.COLUMNS and len(stored) == 4      # the second save replaced the first
    mine = app_inventory.servers_of(APP, stored)
    assert mine["IP"].tolist() == ["10.0.1.1", "10.0.1.2"] and set(mine["Uploaded by"]) == {"owner.one"}
    assert app_inventory.servers_of(APP, stored, active_only=False)["Status"].tolist() == [
        app_inventory.ACTIVE, app_inventory.ACTIVE, app_inventory.WAITING]
    counts = app_inventory.summary(stored).set_index("Application")
    assert counts.loc[APP, ["Servers", "Waiting"]].tolist() == [3, 1] and counts.loc["Other", "Servers"] == 1
    assert app_inventory.servers_of("Other", stored)["Confirmed by"].tolist() == ["admin"]

    assert app_inventory.confirm(APP, ["10.0.7.7", "10.0.1.1"], "the.admin", path=path) == 1   # only the waiting row
    row = app_inventory.load(path).set_index("IP").loc["10.0.7.7"]
    assert row["Status"] == app_inventory.ACTIVE and row["Confirmed by"] == "the.admin"
    app_inventory.save(APP, _servers("10.0.1.1", "10.0.8.8"), "owner.one", waiting={"10.0.8.8"}, path=path)
    assert app_inventory.reject(APP, ["10.0.8.8"], path=path) == 1
    assert app_inventory.remove(APP, path=path) == 1 and app_inventory.load(path)["Application"].tolist() == ["Other"]
    assert app_inventory.load(tmp_path / "nothing.csv").empty
    with pytest.raises(app_inventory.InventoryError):
        app_inventory.save(" ", _servers("10.0.1.1"), "x", path=path)


def test_a_limited_user_cannot_claim_another_applications_servers_unconfirmed(tmp_path):
    reports = {"10.0.1.1": APP, "10.0.1.2": APP, "10.0.5.5": "Payroll"}           # address -> the reports' application
    upload = _servers("10.0.1.1", "10.0.5.5", "10.0.9.9")
    assert app_inventory.needs_confirmation(upload, reports, allowed={APP}) == {"10.0.5.5"}
    assert app_inventory.needs_confirmation(upload, reports, allowed=None) == set()   # admins and unlimited users

    path = tmp_path / "inventory.csv"
    app_inventory.save(APP, upload, "owner.one", waiting={"10.0.5.5"}, path=path)
    rows = app_inventory.servers_of(APP, app_inventory.load(path), active_only=False)
    assert app_inventory.honoured(rows, reports, {APP})["IP"].tolist() == ["10.0.1.1", "10.0.9.9"]
    # a later report files the unknown server under another application: it stops counting for the limited user
    later = {**reports, "10.0.9.9": "Payroll"}
    assert app_inventory.honoured(rows, later, {APP})["IP"].tolist() == ["10.0.1.1"]
    assert app_inventory.honoured(rows, later, None)["IP"].tolist() == ["10.0.1.1", "10.0.9.9"]
    app_inventory.confirm(APP, ["10.0.5.5"], "the.admin", path=path)
    rows = app_inventory.servers_of(APP, app_inventory.load(path), active_only=False)
    assert "10.0.5.5" in app_inventory.honoured(rows, later, {APP})["IP"].tolist()   # confirmed rows always count
    assert app_inventory.compare(["10.0.1.1", "10.0.5.5", "10.0.9.9"], ["10.0.1.1", "10.0.1.2"]) == {
        "both": ["10.0.1.1"], "inventory_only": ["10.0.5.5", "10.0.9.9"], "report_only": ["10.0.1.2"]}


# ---- an application's rows by the source of its servers --------------------------------------------------------
@pytest.fixture()
def page(tmp_path, monkeypatch):
    """The data two applications' reports give, the stored inventory file, and a stand-in for the page state."""
    vulns = pd.DataFrame([finding("10.0.1.1", KERNEL), finding("10.0.1.2", VIM),
                          finding("10.0.5.5", TOMCAT, application="Payroll"),
                          finding("10.0.5.6", TOMCAT, application="Payroll")])
    devices = vulns.drop_duplicates("Device Name")[["Device Name", "Applications", "Environment", "Env Source"]].assign(Platform="P")
    empty = pd.DataFrame()
    data = types.SimpleNamespace(vulns=vulns, mbss=empty, cs=empty, devices=devices)
    viewer = {"access": None}

    def limited(frame):
        allowed = viewer["access"]
        return frame if allowed is None or frame.empty else frame[frame["Applications"].isin(allowed["applications"])]

    path = tmp_path / "inventory.csv"
    monkeypatch.setattr(app_inventory, "inventory_file", lambda: path)
    monkeypatch.setattr(app_scope.state, "filtered", lambda _data: (limited(vulns), empty, empty, limited(devices)))
    monkeypatch.setattr(app_scope.state, "everything", lambda: data)
    monkeypatch.setattr(app_scope.account, "access", lambda: viewer["access"])
    monkeypatch.setattr(app_scope, "st", types.SimpleNamespace(session_state={}))
    return types.SimpleNamespace(data=data, viewer=viewer, path=path)


def test_servers_come_from_the_report_the_inventory_or_both(page):
    assert app_scope.scope(page.data, APP).source == app_scope.REPORT            # nothing stored: the report
    assert not app_scope.available(APP)
    app_inventory.save(APP, _servers("10.0.1.1", "10.0.5.5", "10.0.9.9", environment=DEV), "admin", confirmed=True)
    assert app_scope.available(APP) and app_scope.applications_with_inventory() == [APP]

    report = app_scope.scope(page.data, APP, app_scope.REPORT)
    assert set(report.vulns["Device Name"]) == {"10.0.1.1", "10.0.1.2"}
    assert report.comparison == {"both": ["10.0.1.1"], "inventory_only": ["10.0.5.5", "10.0.9.9"],
                                 "report_only": ["10.0.1.2"]}

    own = app_scope.scope(page.data, APP, app_scope.INVENTORY)
    assert set(own.vulns["Device Name"]) == {"10.0.1.1", "10.0.5.5"}             # the report's 10.0.1.2 is left out
    moved = own.vulns.set_index("Device Name").loc["10.0.5.5"]
    assert moved["Applications"] == APP and moved["Report Application"] == "Payroll"
    assert moved["Environment"] == DEV and moved["Env Source"] == app_scope.SRC_APP_INVENTORY   # the inventory's word
    assert set(own.devices["Device Name"]) == {"10.0.1.1", "10.0.5.5", "10.0.9.9"}  # also the server no report knows
    assert own.hostnames["10.0.9.9"] == "h-9" and own.listed_in("10.0.9.9") == "Inventory only"
    assert own.listed_in("10.0.1.1") == "Report and inventory" and own.listed_in("10.0.1.2") == "Report only"

    both = app_scope.scope(page.data, APP, app_scope.BOTH)
    assert set(both.vulns["Device Name"]) == {"10.0.1.1", "10.0.1.2", "10.0.5.5"} and len(both.vulns) == 3
    assert set(page.data.vulns.loc[page.data.vulns["Device Name"] == "10.0.5.5", "Applications"]) == {"Payroll"}  # untouched


def test_a_limited_user_sees_another_applications_server_only_after_an_admin_confirms(page):
    page.viewer["access"] = {"applications": frozenset({APP}), "groups": ["Cache team"]}
    reports = app_scope.report_applications(page.data)
    upload = _servers("10.0.1.1", "10.0.5.5")
    waiting = app_inventory.needs_confirmation(upload, reports, {APP})
    app_inventory.save(APP, upload, "owner.one", waiting)
    held = app_scope.scope(page.data, APP, app_scope.INVENTORY)
    assert set(held.vulns["Device Name"]) == {"10.0.1.1"} and held.waiting["IP"].tolist() == ["10.0.5.5"]
    assert "Payroll" not in set(held.vulns.get("Report Application", pd.Series(dtype=str)))
    app_inventory.confirm(APP, ["10.0.5.5"], "the.admin")
    assert set(app_scope.scope(page.data, APP, app_scope.INVENTORY).vulns["Device Name"]) == {"10.0.1.1", "10.0.5.5"}
    assert app_scope.applications_with_inventory() == [APP]
    app_inventory.save("Payroll", _servers("10.0.5.6"), "admin", confirmed=True)
    assert app_scope.applications_with_inventory() == [APP]                      # Payroll is outside this user's limit
