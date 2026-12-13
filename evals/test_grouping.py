"""The Application view's building blocks: fix groups, control families, the report's own fix,
the per-server table, the work estimate behind the schedule, and the email's application parts."""
from __future__ import annotations

from datetime import datetime

import pandas as pd
import pytest

import settings
from tools import grouping
from tools.environment import DEV, PROD
from tools.saudi_calendar import SaudiCalendar
from ui import handoff
from workflows import email_report as mail, schedule

NOW = datetime.fromisoformat("2026-11-18T18:00+03:00")
APP = "Cache-DB"
PACKAGES = "Package\tInstalled Version\tRequired Version\n{rows}"


def packages(*rows: tuple[str, str, str]) -> str:
    return PACKAGES.format(rows="\n".join("\t".join(row) for row in rows))


def vulnerability(server, environment, title, topic="OS Issue", severity="High", sla="Breached", age=100,
                  results="", system="Red Hat Enterprise Linux 8.10", solution=""):
    return {"Applications": APP, "Device Name": server, "Environment": environment, "Env Source": "Server list",
            "Title": title, "Topic": topic, "Severity": severity, "SLA Status": sla, "Ageing in Days": age,
            "Results": results, "Operating System": system, "OS Family": "RHEL 8", "Solution": solution,
            "Section Manager": "Someone Important"}


KERNEL_OLD = "Red Hat Update for kernel (RHSA-2026:1001)"
KERNEL_NEW = "Red Hat Update for kernel security (RHSA-2026:2002)"
GLIBC = "Red Hat Update for glibc (RHSA-2026:3003)"
VIM = "Red Hat Update for vim security (RHSA-2026:4004)"
LOG4J = "Apache Log4j Remote Code Execution (RCE) Vulnerability"
TOMCAT = "Apache Tomcat 9.0 Information Disclosure Vulnerability"


@pytest.fixture()
def vulns() -> pd.DataFrame:
    rows = []
    for server, environment in (("10.0.0.1", DEV), ("10.0.1.1", PROD), ("10.0.1.2", PROD)):
        rows += [
            vulnerability(server, environment, KERNEL_OLD,
                          results=packages(("kernel", "4.18.0-553.5", "4.18.0-553.9"),
                                           ("kernel-tools", "4.18.0-553.5", "4.18.0-553.9"))),
            vulnerability(server, environment, KERNEL_NEW,
                          results=packages(("kernel", "4.18.0-553.5", "4.18.0-553.10"))),
            vulnerability(server, environment, VIM, severity="Medium", sla="Within SLA", age=5,
                          results=packages(("vim-common", "8.0.1763-32", "8.0.1763-34")),
                          solution='Refer to <A HREF="https://example.com">RHSA-2026:4004</A> for patch information.'),
        ]
    rows.append(vulnerability("10.0.1.1", PROD, LOG4J, topic="Application Issue", sla="Due soon", age=20,
                              results="PATH\tINSTALLED_VERSION\tREQUIRED_VERSION\n/opt/app/lib/log4j-core.jar\t2.14.1\t2.17.1"))
    rows.append(vulnerability("10.0.1.1", PROD, TOMCAT, topic="Application Issue", severity="Low", sla="Within SLA", age=3))
    return pd.DataFrame(rows)


@pytest.fixture()
def mbss() -> pd.DataFrame:
    rows = []
    for server, environment in (("10.0.0.1", DEV), ("10.0.1.1", PROD)):
        for control, criticality in (("Status of the 'PermitRootLogin' setting in the 'sshd_config' file", "Critical"),
                                     ("Status of the 'MaxAuthTries' setting in the 'sshd_config' file", "High"),
                                     ("Status of the 'noexec' option for '/tmp' partition using 'mount' command", "Medium")):
            rows.append({"Applications": APP, "Device Name": server, "Environment": environment,
                         "Env Source": "Server list", "Control Description": control, "Criticality": criticality,
                         "OS Family": "Linux", "Days Failing": 40, "Qualys Control ID": "1",
                         "Remediation": "Edit the file <b>as root</b>."})
    return pd.DataFrame(rows)


@pytest.fixture()
def cs() -> pd.DataFrame:
    def row(server, environment, edr, agent):
        return {"Applications": APP, "Device Name": server, "Host Name": f"host-{server[-1]}", "Environment": environment,
                "Env Source": "Server list", "Antivirus State": "Implemented", "EDR State": edr, "SIEM State": "Implemented",
                "Vulnerability scan State": "Implemented", "Qualys agent State": agent,
                "Supported OS State": "Not in report", "Attivo State": "Not in report",
                "Gaps": int(edr in grouping.GAP_STATES) + int(agent in grouping.GAP_STATES)}
    return pd.DataFrame([row("10.0.0.1", DEV, "Implemented", "Implemented"), row("10.0.1.1", PROD, "Gap", "Partial"),
                         row("10.0.1.2", PROD, "Implemented", "Gap")])


# ---- which group a finding belongs to -----------------------------------------------------------------
@pytest.mark.parametrize("title, label, restart", [
    (KERNEL_OLD, "Linux kernel updates", grouping.HOST),
    ("Linux Kernel Local Privilege Escalation Vulnerability (Dirty Frag)", "Linux kernel updates", grouping.HOST),
    (VIM, "Linux package updates", grouping.SERVICE),
    (GLIBC, "Linux package updates", grouping.HOST),                    # every process uses it: reboot
    ("SUSE Enterprise Linux Security Update for curl (SUSE-SU-2026:1234-1)", "Linux package updates", grouping.SERVICE),
    ("Microsoft Windows Server Security Update for October 2026", "Windows updates", grouping.HOST),
    ("Microsoft Desktop Window Manager Elevation of Privilege Vulnerability", "Windows updates", grouping.HOST),
    ("Microsoft .NET Framework Update for October 2026", "Microsoft .NET updates", grouping.SERVICE),
    ("Microsoft SQL Server Remote Code Execution Vulnerability", "Microsoft SQL Server", grouping.SERVICE),
    ("Microsoft Edge Based on Chromium Prior to 156.0.4314.42 Multiple Vulnerabilities", "Web browsers", grouping.NONE),
    ("EOL/Obsolete Operating System: Red Hat Enterprise Linux 7.9 Detected", "Operating system past end of support",
     grouping.HOST),
    ("EOL/Obsolete Software: Apache Log4j 1.X Detected", "Apache Log4j", grouping.SERVICE),   # the specific fix wins
    ("EOL/Obsolete Software: Python 2.6.x Detected", "Software past end of support", grouping.SERVICE),
    ("Oracle Java Standard Edition (SE) Critical Patch Update - April 2026", "Java runtime", grouping.SERVICE),
    ("Red Hat OpenJDK Java (for Middleware) Security Update", "Java runtime", grouping.SERVICE),
    ("SSL Certificate - Expired", "TLS and certificates", grouping.SERVICE),
    ("SSH Prefix Truncation Vulnerability", "SSH service", grouping.SERVICE),
    ("Readable SNMP Information", "Exposed network services", grouping.SERVICE),
    ("VMware ESXi 7.0 Multiple Security Vulnerabilities", "VMware ESXi and vCenter", grouping.HOST),
    (TOMCAT, "Apache Tomcat", grouping.SERVICE),
    ("Apache Tomcat 10 Authentication Bypass", "Apache Tomcat", grouping.SERVICE),
    ("ElasticSearch Beats Multiple Vulnerabilities (ESA-2025-30)", "Elastic Stack", grouping.SERVICE),
    ("Elasticsearch Kibana Cross-Site Scripting Vulnerability", "Elastic Stack", grouping.SERVICE),
    ("Notepad++ Updater Hijacking Vulnerability", "Notepad++", grouping.SERVICE),
    ("Notepad++ Curl Security Vulnerability", "Notepad++", grouping.SERVICE),
    ("Node.js Multiple Security Vulnerabilities", "Node.js", grouping.SERVICE),
    ("Apache CXF Multiple Vulnerabilities", "Apache CXF", grouping.SERVICE),
    ("Oracle MySQL Server April 2026 Critical Patch Update", "Oracle MySQL", grouping.SERVICE),
    ("PATH Variable Contains World Writable Directory", grouping.OTHER, grouping.SERVICE),
])
def test_findings_are_grouped_by_the_fix_that_closes_them(title, label, restart):
    _, found, needs = grouping.kind_of(title)
    assert (found, needs) == (label, restart)


def test_one_group_per_product_however_the_title_is_worded():
    titles = ["Apache Zookeeper Common/Default Nodes Accessible", "Apache ZooKeeper Multiple Security Vulnerabilities"]
    frame = grouping.with_groups(pd.DataFrame({"Title": titles, "Device Name": ["10.0.0.1", "10.0.0.1"]}))
    assert frame[grouping.GROUP_KEY].nunique() == 1 and frame[grouping.GROUP].nunique() == 1


def test_group_table_counts_work_not_findings(vulns):
    table = grouping.vulnerability_groups(vulns).set_index("Group")
    kernel = table.loc["Linux kernel updates"]
    assert kernel[["Findings", "Unique findings", "Servers", "Past SLA"]].tolist() == [6, 2, 3, 6]
    assert kernel["Restart"] == "Host reboot" and kernel["Owner"] == "OS Issue"
    assert table.loc["Linux package updates", "Restart"] == "Service restart"
    assert table.index[0] == "Linux kernel updates"                      # the group on most servers comes first
    assert set(table.index) == {"Linux kernel updates", "Linux package updates", "Apache Log4j", "Apache Tomcat"}


# ---- MBSS and CS ------------------------------------------------------------------------------------------
@pytest.mark.parametrize("control, os_family, family", [
    ("Status of the 'Banner' setting in the 'sshd_config' file", "Linux", "SSH server settings"),
    ("Status of the current setting for 'net.ipv4.conf.all.secure_redirects' network parameter", "Linux",
     "Kernel and network parameters"),
    ("Status of the 'nodev' mount option setting for the '/home partition' defined in the '/etc/fstab' file", "Linux",
     "File systems and mount options"),
    ("Status of the 'Minimum Password Age' setting", "Linux", "Accounts, passwords and sessions"),
    ("Status of the 'Permissions' settings for the '/etc/cron.daily' directory", "Linux",
     "Scheduled jobs and file permissions"),
    ("Status of the 'avahi' package.", "Linux", "Unneeded packages and services"),
    ("Status of SELinux, using getenforce utility", "Linux", "SELinux"),
    ("Status of the audit setting 'Process Creation' (advanced audit setting)", "Windows", "Windows audit policy"),
    ("Status of the 'Windows Firewall: Firewall state (Public)' setting", "Windows", "Windows Firewall"),
    ("Current list of Groups and User Accounts granted the 'Deny log on locally' right", "Windows", "Windows user rights"),
    ("Status of the 'Allow Telemetry' setting", "Windows", "Windows policy settings"),
    ("Status of the Red Hat subscription-manager identity", "Linux", "Other baseline settings"),
])
def test_mbss_controls_fall_into_families(control, os_family, family):
    assert grouping.control_family(control, os_family) == family
    assert grouping.family_fix(family)


def test_mbss_and_cs_tables(mbss, cs):
    families = grouping.mbss_groups(mbss).set_index("Group")
    assert families.loc["SSH server settings", ["Failed checks", "Controls", "Servers"]].tolist() == [4, 2, 2]
    assert families.loc["SSH server settings", "Worst criticality"] == "Critical"
    fix = grouping.mbss_fix(grouping.with_families(mbss))
    assert "<b>" not in fix["Remediation"].iloc[0] and "as root" in fix["Remediation"].iloc[0]   # no HTML left
    controls = grouping.cs_groups(cs).set_index("Control")
    assert controls.loc["Qualys agent", ["Gap", "Partial", "Servers"]].tolist() == [1, 1, 2]
    assert "Supported OS" not in controls.index and "Attivo" not in controls.index     # not in this report
    assert controls.loc["EDR", "Servers"] == 1 and "Antivirus" not in controls.index


# ---- the fix the report gives ---------------------------------------------------------------------------
def test_scan_results_are_read_for_packages_paths_and_patches():
    found = grouping.parse_result(packages(("glibc", "2.28-251.48", "2.28-251.53"), ("glibc-common", "2.28-251.48", "2.28-251.53")))
    assert found["packages"] == [("glibc", "2.28-251.48", "2.28-251.53"), ("glibc-common", "2.28-251.48", "2.28-251.53")]
    found = grouping.parse_result("KB5043051 is not installed\n%windir%\\system32\\ntoskrnl.exe  Version is  10.0.14393.6981")
    assert found["patches"] == ["KB5043051"] and not found["packages"]
    assert grouping.parse_result(None) == {"packages": [], "paths": [], "patches": []}


def test_report_fix_asks_for_the_highest_version_once(vulns):
    grouped = grouping.with_groups(vulns)
    fix = grouping.report_fix(grouped[grouped[grouping.GROUP] == "Linux kernel updates"])
    needed = fix["packages"].set_index("Package")
    assert needed.loc["kernel", "Required version"] == "4.18.0-553.10"       # .10 is newer than .9
    assert needed.loc["kernel", "Servers"] == 3
    assert fix["commands"][0] == "sudo dnf update -y kernel kernel-tools" and "sudo reboot" in fix["commands"]
    assert fix["advisories"] == ["RHSA-2026:2002", "RHSA-2026:1001"]
    other = grouping.report_fix(grouped[grouped[grouping.GROUP] == "Linux package updates"])
    assert other["commands"][0] == "sudo dnf update -y vim-common" and "sudo reboot" not in other["commands"]
    assert other["solutions"][0][1] == "Refer to RHSA-2026:4004 for patch information."     # no HTML left
    log4j = grouping.report_fix(grouped[grouped[grouping.GROUP] == "Apache Log4j"])
    assert log4j["paths"].iloc[0].tolist() == ["/opt/app/lib/log4j-core.jar", "2.14.1", "2.17.1", 1]
    assert log4j["commands"] == []                                            # no command is invented for products


def test_old_red_hat_uses_yum(vulns):
    old = grouping.with_groups(vulns.assign(**{"Operating System": "Red Hat Enterprise Linux Server 7.9"}))
    fix = grouping.report_fix(old[old[grouping.GROUP] == "Linux package updates"])
    assert fix["commands"][0].startswith("sudo yum update -y ")


def test_insights_say_how_wide_how_late_and_what_one_fix_closes(vulns):
    grouped = grouping.with_groups(vulns)
    rows = grouped[grouped[grouping.GROUP] == "Linux kernel updates"]
    text = " ".join(grouping.group_insights(rows, 3, grouping.report_fix(rows)))
    assert "6 open finding(s) from 2 different" in text and "3 of 3 server(s)" in text
    assert "6 finding(s) are past SLA" in text and "need a reboot" in text and "One update run closes all 2" in text


# ---- one row per server -----------------------------------------------------------------------------------
def test_server_table_shows_each_check_per_server(vulns, mbss, cs):
    devices = pd.DataFrame({"Applications": APP, "Device Name": ["10.0.0.1", "10.0.1.1", "10.0.1.2", "10.0.1.3"],
                            "Environment": [DEV, PROD, PROD, PROD]})
    table = grouping.server_table(vulns, mbss, cs, devices, {"10.0.1.1": "cache-prod-1"}).set_index("Server")
    busy = table.loc["10.0.1.1"]
    assert busy["Host name"] == "cache-prod-1" and busy["Environment"] == PROD
    assert busy[["Vulnerabilities", "Past SLA", "Fix groups", "MBSS failed", "CS gaps"]].tolist() == [5, 2, 4, 3, 2]
    assert busy["Kinds of findings"].startswith("Linux kernel updates 2") and "1 more" in busy["Kinds of findings"]
    assert busy["CS controls missing"] == "EDR, Qualys agent" and busy["Reboot"] == "Yes"
    assert busy["Reboot because"] == "Kernel update"
    clean = table.loc["10.0.1.3"]                                   # in the application, nothing open on it
    assert clean[["Vulnerabilities", "MBSS failed", "CS gaps"]].tolist() == [0, 0, 0] and clean["Reboot"] == "No"
    assert table.index[0] == "10.0.1.1"                             # most past SLA first
    assert grouping.server_packages(vulns[vulns["Device Name"] == "10.0.0.1"]).set_index("Package").loc[
        "kernel"].tolist() == ["4.18.0-553.5", "4.18.0-553.10"]


def test_a_group_is_one_question_for_the_model(vulns, mbss):
    grouped = grouping.with_groups(vulns)
    rows = grouped[grouped[grouping.GROUP] == "Linux kernel updates"]
    finding = grouping.group_finding(APP, "Linux kernel updates", "kernel", rows)
    assert finding["Title"] == f"Linux kernel updates · {APP}" and "kernel -> 4.18.0-553.10" in finding["Results"]
    assert KERNEL_NEW in finding["Description"] and "10.0." not in finding["Description"] + finding["Results"]
    single = grouping.group_finding(APP, "Apache Log4j", "log4j", grouped[grouped[grouping.GROUP] == "Apache Log4j"])
    assert single["Title"] == LOG4J                                  # one finding: the finding itself, so answers are reused
    families = grouping.with_families(mbss)
    family = grouping.family_finding(APP, "SSH server settings", families[families[grouping.FAMILY] == "SSH server settings"])
    assert family["Control Description"] == f"SSH server settings · {APP}" and "PermitRootLogin" in family["Expected Configuration"]


# ---- the schedule follows the work ------------------------------------------------------------------------
def test_work_estimate_grows_with_the_kinds_of_fix_not_the_number_of_advisories(vulns, mbss, cs):
    policies = settings.load_policies()
    context = schedule.build_context(APP, vulns, mbss, cs)
    assert context["per_server"]["10.0.1.1"]["fix_groups"] == 2 and context["per_server"]["10.0.1.1"]["reboot"]
    assert context["reboots"] == {DEV: 1, PROD: 2}
    minutes = schedule._server_minutes(context, policies)
    base, rules = policies["scheduling"]["minutes_per_server"], policies["scheduling"]["complexity"]
    # 10.0.1.2: three advisories but one update run and one reboot, plus one missing control
    assert minutes["10.0.1.2"] == base["os_patching"] + rules["reboot_minutes"] + base["cs_control"]
    assert minutes["10.0.1.1"] > minutes["10.0.1.2"] > 0             # two products, MBSS and two controls on top
    effort = schedule.effort(context, policies)
    assert effort[PROD]["servers"] == 2 and effort[PROD]["reboots"] == 2
    assert effort[PROD]["minutes"] == minutes["10.0.1.1"] + minutes["10.0.1.2"] and effort[PROD]["level"] in schedule.LEVELS
    plain = {**policies, "scheduling": {k: v for k, v in policies["scheduling"].items() if k != "complexity"}}
    assert schedule._server_minutes(context, plain)["10.0.1.2"] == base["os_patching"] + base["cs_control"]


def test_heavy_production_work_gets_a_canary_wave(vulns, mbss, cs):
    policies = settings.load_policies()
    context = schedule.build_context(APP, vulns, mbss, cs)
    assert schedule.wave_counts(context, policies, "automatic") == {DEV: 1, PROD: 1}
    more = pd.concat([vulns] + [vulns[vulns["Device Name"] == "10.0.1.1"].assign(**{"Device Name": f"10.0.2.{n}"})
                                for n in range(1, 4)])
    waves = {**policies["scheduling"]["waves"], "automatic_split_production_work_hours": 2}
    light = {**policies, "scheduling": {**policies["scheduling"], "waves": waves}}
    assert schedule.wave_counts(schedule.build_context(APP, more, mbss, cs), light, "automatic")[PROD] == 2


def test_recommended_plan_and_the_rules_per_environment(vulns, mbss, cs):
    policies = settings.load_policies()
    calendar = SaudiCalendar(policies)
    context, counts, plan = schedule.recommended_plan(APP, vulns, mbss, cs, calendar, policies, NOW)
    assert counts == {DEV: 1, PROD: 1} and [wave["environment"] for wave in plan["waves"]] == [DEV, PROD]
    assert any("Host restart on 2 server(s)" in item for item in plan["waves"][1]["work_items"])
    assert plan["waves"][1]["downtime_expected"]
    advice = " ".join(schedule.environment_advice(context, policies))
    assert "Development (1 server(s)): fixes can be applied at any time" in advice
    assert "Production (2 server(s)): only outside working hours" in advice and "never on a Saudi public holiday" in advice
    assert "2 of them need a restart" in advice
    empty = pd.DataFrame()
    assert schedule.recommended_plan(APP, empty, empty, empty, calendar, policies, NOW)[2] is None
    assert handoff.same_plan(plan, {**plan, "generated_at": "later"})
    assert not handoff.same_plan(plan, {**plan, "waves": plan["waves"][:1]})


# ---- the email for one application --------------------------------------------------------------------------
def _email(vulns, mbss, cs, **options):
    devices = vulns.drop_duplicates("Device Name")[["Applications", "Device Name", "Environment"]]
    info = mail.insights(vulns, mbss, cs, devices)
    analysis = mail.application_analysis(APP, vulns, mbss, cs, devices, hostnames={"10.0.1.1": "cache-prod-1"}, **options)
    return info, analysis


def test_email_names_no_server_unless_the_sender_asks(vulns, mbss, cs):
    info, analysis = _email(vulns, mbss, cs)
    options = {"scope": APP, "report_dates": {}, "generated_at": NOW}
    for body in (mail.render_html(info, analysis=analysis, **options), mail.render_text(info, analysis=analysis, **options)):
        assert "Linux kernel updates" in body and "SSH server settings" in body and "Qualys agent" in body
        assert "Install the newest kernel and reboot" in body
        assert "10.0." not in body and "cache-prod-1" not in body and "Someone Important" not in body
    info, analysis = _email(vulns, mbss, cs, servers=True)
    for body in (mail.render_html(info, analysis=analysis, **options), mail.render_text(info, analysis=analysis, **options)):
        assert "10.0.1.1" in body and "cache-prod-1" in body and "server by server" in body.lower()
        assert "Someone Important" not in body
    listed = mail.application_analysis(APP, vulns, mbss, cs, pd.DataFrame(), servers=True, max_servers=2)
    assert len(listed["servers"]) == 2 and listed["more_servers"] == 1


def test_email_schedule_is_approved_or_only_recommended(vulns, mbss, cs):
    policies = settings.load_policies()
    context, _, plan = schedule.recommended_plan(APP, vulns, mbss, cs, SaudiCalendar(policies), policies, NOW)
    proposal = mail.schedule_section(plan, context, policies)
    assert not proposal["approved"] and "not yet approved" in proposal["title"] and proposal["server_lists"] == []
    assert list(proposal["waves"]["Environment"]) == [DEV, PROD]
    agreed = mail.schedule_section(plan, context, policies, approved_by="an.engineer", approved_at=NOW, servers=True)
    assert agreed["approved"] and "Approved by an.engineer on 18 Nov 2026 18:00" in agreed["status"]
    assert agreed["server_lists"][1] == ("Production", "10.0.1.1, 10.0.1.2")
    info, _ = _email(vulns, mbss, cs)
    message = mail.build_message(vulns, mbss, cs, pd.DataFrame(), to=["someone@example.com"], subject="s", scope=APP,
                                 info=info, schedule=proposal, generated_at=NOW)
    text = message.get_body(("plain",)).get_content()
    assert "RECOMMENDED FIX AND RESTART WINDOWS (NOT YET APPROVED)" in text and "outside working hours" in text
    assert "10.0." not in text
    assert mail.schedule_section(None, context, policies) is None
