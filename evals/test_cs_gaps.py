"""What counts as a CS control gap, and that every report field reaches the tables.

The gap rules are the list the security team works with:
Obsolete OS = Yes · VM Integration = Not Reachable / Scanned without Authentication · EDR Server, Antivirus,
SIEM, Attivo = Not Implemented · Qualys Agent = Not Implemented or blank. Nothing else is a gap.
"""
from __future__ import annotations

import pandas as pd
import pytest

from tools import data_loader as dl
from tools import explore, grouping, history, reboot
from ui import components
from ui.views import cs_controls as cs_view
from ui.views import explore as explore_view
from ui.views import mbss as mbss_view
from workflows import export, schedule

APP = "Cache-DB"


def report(**columns) -> pd.DataFrame:
    """A CS report as it comes out of the workbook: five servers, everything in place unless a column says so."""
    servers = [f"10.0.1.{n}" for n in range(1, 6)]
    base = {"Applications": APP, "Device Name": servers, "Host Name": [f"cache-{n}" for n in range(1, 6)],
            "Antivirus": "Implemented", "EDR Server": "Implemented", "SIEM": "Implemented",
            "VM Integration": "Scanned with Authentication", "Qualys Agent": "Implemented",
            "PAM-NIAM-ISE": "Implemented", "AV Score": 1.0, "EDR Score": 1.0, "PAM Score": 1.0}
    return pd.DataFrame({**base, **columns})


# ---- the rule per control --------------------------------------------------------------------------------
@pytest.mark.parametrize("control, wording, state", [
    ("Supported OS", "Yes", "Gap"), ("Supported OS", " yes ", "Gap"), ("Supported OS", "No", "Implemented"),
    ("Supported OS", None, "Unknown"),
    ("Vulnerability scan", "Not Rechable", "Gap"),               # the report's own spelling
    ("Vulnerability scan", "Not Reachable", "Gap"),
    ("Vulnerability scan", "Scanned without  Authentication", "Gap"),
    ("Vulnerability scan", "Scanned with Authentication", "Implemented"),
    ("Vulnerability scan", "Scanned - Authentication Not Applicable", "Not in scope"),
    ("EDR", "Not Implemented", "Gap"), ("Antivirus", "NOT IMPLEMENTED", "Gap"), ("SIEM", "Not Implemented", "Gap"),
    ("Attivo", "Not Implemented", "Gap"), ("Attivo", "Implemented", "Implemented"),
    ("Qualys agent", "Not Implemented", "Gap"), ("Qualys agent", None, "Gap"), ("Qualys agent", "  ", "Gap"),
    # what is not on the list is never a gap
    ("Antivirus", None, "Unknown"), ("EDR", "", "Unknown"), ("SIEM", "In progress", "Unknown"),
    ("EDR", "Not supported and No Alternative Control Implemented", "Not supported"),
    ("Antivirus", "Open with Exception", "Exception"), ("SIEM", "Out of Scope", "Not in scope"),
    ("Antivirus", "Not Applicable", "Not in scope"),
])
def test_only_the_listed_values_are_a_gap(control, wording, state):
    assert dl._cs_state(control, pd.Series([wording]), None).tolist() == [state]
    assert dl.cs_is_gap(control, wording) == (state == "Gap")


def test_blank_reads_as_a_gap_only_for_the_qualys_agent():
    assert dl.cs_is_gap("Qualys agent", "(blank)") and not dl.cs_is_gap("Antivirus", "(blank)")
    assert dl.cs_gap_rule("Qualys agent") == "Not Implemented or (blank)"
    assert dl.cs_gap_rule("Vulnerability scan") == "Not Reachable or Scanned without Authentication"


def test_a_score_between_0_and_1_marks_a_gap_as_partial_and_never_hides_it():
    states = dl._cs_state("EDR", pd.Series(["Not Implemented"] * 3 + ["Implemented"]), pd.Series([0.5, 1.0, -1.0, 0.5]))
    assert states.tolist() == ["Partial", "Gap", "Gap", "Implemented"]


# ---- a whole report ----------------------------------------------------------------------------------------
def test_report_with_every_control_counts_the_seven_and_nothing_else():
    cs = dl._prepare_cs(report(**{
        "obsolete os": ["Yes", "No", "No", "No", "No"],                       # another spelling of the header
        "Attivo": ["Implemented", "Not Implemented", "Implemented", "Implemented", "Implemented"],
        "VM Integration": ["Scanned with Authentication", "Not Rechable", "Scanned without Authentication",
                           "Scanned with Authentication", "Scanned with Authentication"],
        "Qualys Agent": ["Implemented", "Implemented", None, "Implemented", "Implemented"],
        "EDR Server": ["Implemented"] * 3 + ["Not supported and No Alternative Control Implemented", "Implemented"],
        "Antivirus": ["Implemented"] * 3 + ["Open with Exception", "Implemented"],
        "PAM-NIAM-ISE": ["Not Implemented"] * 5,                              # shown, never counted
    }))
    assert dl.cs_controls_in(cs) == list(dl.CS_CONTROLS)
    assert cs["Gaps"].tolist() == [1, 2, 2, 0, 0]
    assert cs["Controls with a gap"].tolist() == ["Supported OS", "Vulnerability scan, Attivo",
                                                  "Vulnerability scan, Qualys agent", "", ""]
    assert "PAM State" not in cs and cs["PAM-NIAM-ISE"].eq("Not Implemented").all()
    assert cs.loc[3, ["EDR State", "Antivirus State"]].tolist() == ["Not supported", "Exception"]
    long = dl.cs_long(cs)
    assert set(long["Control"]) == set(dl.CS_CONTROLS) and "PAM" not in set(long["Control"])
    assert long.loc[(long["Control"] == "EDR") & (long["Device Name"] == "10.0.1.1"), "Score"].tolist() == [1.0]
    summary = dl.summarise(dl.CS, cs.assign(Platform="P"))
    assert int(summary["CS gaps"].sum()) == 5 and int(summary["Servers with a CS gap"].sum()) == 3


def test_report_without_the_optional_columns_leaves_those_controls_out():
    cs = dl._prepare_cs(report(**{"SIEM": ["Not Implemented"] + ["Implemented"] * 4}))
    assert dl.cs_controls_in(cs) == ["Vulnerability scan", "EDR", "Antivirus", "SIEM", "Qualys agent"]
    assert cs["Supported OS State"].eq(dl.NOT_REPORTED).all() and cs["Attivo State"].eq(dl.NOT_REPORTED).all()
    assert cs["Gaps"].tolist() == [1, 0, 0, 0, 0]
    assert set(dl.cs_long(cs)["Control"]) == {"Vulnerability scan", "EDR", "Antivirus", "SIEM", "Qualys agent"}
    assert grouping.cs_groups(cs)["Control"].tolist() == ["SIEM"]
    rules = cs_view.gap_rules(cs).set_index("Control")
    assert rules.loc["Attivo", "In this report"] == "No" and pd.isna(rules.loc["Attivo", "Servers with a gap"])
    assert rules.loc["SIEM", ["Report column", "Servers with a gap"]].tolist() == ["SIEM", 1]
    assert rules.loc["Supported OS", "Counts as a gap when it says"] == "Yes"
    # the workbook's coverage block skips the controls the report does not have
    summary = export.application_summary(pd.DataFrame(), pd.DataFrame(), cs.assign(Platform="P"), pd.DataFrame())
    assert int(summary["SIEM gaps"].sum()) == 1 and int(summary["Attivo gaps"].sum()) == 0


def test_a_control_new_in_this_weeks_report_is_named_as_such():
    before = dl._prepare_cs(report())
    now = dl._prepare_cs(report(**{"Attivo": ["Not Implemented"] + ["Implemented"] * 4,
                                   "SIEM": ["Not Implemented"] + ["Implemented"] * 4}))
    changes = history.cs_changes(now.assign(Platform="P"), before.assign(Platform="P")).set_index("Control")
    assert changes.loc["Attivo", ["Change", "Change detail"]].astype(str).tolist() == ["New gap", history.NEW_CONTROL]
    assert changes.loc["SIEM", ["Change", "Change detail"]].astype(str).tolist() == ["New gap", ""]


# ---- every field reaches the tables -----------------------------------------------------------------------
def test_the_servers_table_opens_with_every_report_field_and_its_score():
    cs = dl._prepare_cs(report(**{"Obsolete OS": "No", "Attivo": "Implemented", "Attivo Score": 1.0,
                                  "EDR Source": "XDR", "VM Score": 1.0, "SIEM Score": 1.0}))
    cs = cs.assign(Environment="Production", Reboot="No")
    columns = cs_view.server_columns(cs)
    for field in ("Obsolete OS", "VM Integration", "VM Score", "EDR Server", "EDR Score", "Antivirus", "AV Score",
                  "SIEM", "SIEM Score", "Attivo", "Attivo Score", "Qualys Agent", "EDR Source", "PAM-NIAM-ISE",
                  "PAM Score", "Gaps", "Controls with a gap", "Host Name", "Reboot"):
        assert field in columns, field
    assert columns.index("Device Name") < columns.index("Gaps") < columns.index("Obsolete OS")
    assert set(export.CS_COLUMNS) >= {"AV Score", "EDR Score", "SIEM Score", "VM Score", "PAM Score", "PAM-NIAM-ISE",
                                      "EDR Source", "Qualys Agent", "Obsolete OS", "Attivo"}
    assert {"MBSS Score", "Tracking Method", "VM Authentication", "Source Check ID"} <= set(export.MBSS_COLUMNS)
    assert {"MBSS Score", "Posture Evidence", "Expected Configuration", "Remediation", "RATIONALE", "Policy ID",
            "Source Check ID", "Config Scan ID", "Tracking Method", "VM Authentication", "VM Integration",
            "Last Scan Date Time", "Last Compliance Scan Date Time", "Posture Modified Date",
            "Overall Status"} <= set(mbss_view.ROW_COLUMNS)


def test_mbss_tables_count_the_score_as_the_report_gives_it():
    frame = pd.DataFrame({
        "Device Name": ["10.0.1.1", "10.0.1.1", "10.0.1.2"], "Applications": APP,
        "Qualys Control ID": ["1", "2", "1"], "Control Description": ["SSH root login", "Audit log", "SSH root login"],
        "Criticality": ["Critical", "High", "Critical"], "OS Family": "Linux", "Days Failing": [10, 20, 30],
        "MBSS Score": [-1, 1, 1], "Policy ID": [613510, 613510, 610505], "Source Check ID": ["a", "b", "a"],
        "Reboot": ["No", "No", "No"]})
    per_server = mbss_view._score_counts(frame, ["Device Name"]).set_index("Device Name")
    assert per_server.loc["10.0.1.1", ["MBSS Score -1", "MBSS Score 1"]].tolist() == [1, 1]
    assert per_server.loc["10.0.1.2", ["MBSS Score -1", "MBSS Score 1"]].tolist() == [0, 1]
    grouped = mbss_view._grouped(frame).set_index("Control")
    assert grouped.loc["SSH root login", ["Servers", "MBSS Score -1", "MBSS Score 1"]].tolist() == [2, 1, 1]
    assert grouped.loc["SSH root login", "Policy"] == "610505, 613510" and grouped.loc["Audit log", "Source check"] == "b"


def test_long_text_is_cut_in_the_table_only():
    frame = pd.DataFrame({"Posture Evidence": ["<b>PermitRootLogin</b> yes " + "x" * 400, "short", None],
                          "MBSS Score": [-1, 1, 1]})
    shown = components._clipped(frame)
    assert len(shown.loc[0, "Posture Evidence"]) == components.LONG_TEXT + 1 and shown.loc[0, "Posture Evidence"][-1] == "…"
    assert shown.loc[0, "Posture Evidence"].startswith("PermitRootLogin yes")        # no HTML left
    assert shown.loc[1, "Posture Evidence"] == "short" and pd.isna(shown.loc[2, "Posture Evidence"])
    assert len(frame.loc[0, "Posture Evidence"]) > 400 and shown["MBSS Score"].tolist() == [-1, 1, 1]


# ---- Explore data opens on the gap filters ------------------------------------------------------------------
def test_explore_opens_the_cs_report_on_the_gap_values():
    cs = dl._prepare_cs(report(**{
        "Obsolete OS": ["Yes", "No", "No", "No", "No"],
        "VM Integration": ["Scanned with Authentication", "Not Rechable", "Scanned without Authentication",
                           "Scanned with Authentication", "Scanned with Authentication"],
        "Qualys Agent": ["Implemented", "Implemented", None, "Implemented", "Implemented"],
        "Antivirus": ["Implemented"] * 3 + ["Open with Exception", "Implemented"],
    }))
    filters = explore_view.gap_filters(cs, explore.profile(cs))
    assert filters == {"Obsolete OS": ["Yes"], "VM Integration": ["Not Rechable", "Scanned without Authentication"],
                       "Qualys Agent": [explore.BLANK]}          # controls without a gap in scope get no filter
    rules = [explore.Rule(column, explore.IS_ANY, values=tuple(values)) for column, values in filters.items()]
    any_gap = cs[explore.apply(cs, rules, match=explore.ANY)]
    assert any_gap["Device Name"].tolist() == cs.loc[cs["Gaps"] > 0, "Device Name"].tolist()   # the same servers
    assert not explore.apply(cs, rules).any()                    # every filter at once: no server has all three


def test_any_filter_ignores_rules_that_are_not_in_use():
    frame = pd.DataFrame({"A": ["x", "y", "z"], "B": ["1", "2", "3"]})
    empty = explore.Rule("B", explore.IS_ANY)
    assert explore.apply(frame, [explore.Rule("A", explore.IS_ANY, values=("x",)), empty],
                         match=explore.ANY).tolist() == [True, False, False]
    assert explore.apply(frame, [empty], match=explore.ANY).all()
    both = [explore.Rule("A", explore.IS_ANY, values=("x",)), explore.Rule("B", explore.IS_ANY, values=("3",))]
    assert explore.apply(frame, both, match=explore.ANY).tolist() == [True, False, True]
    assert explore.apply(frame, both, skip="A", match=explore.ANY).tolist() == [False, False, True]


# ---- an obsolete operating system ends in a reboot -----------------------------------------------------------
def test_an_obsolete_os_is_the_one_cs_gap_that_reboots():
    cs = dl._prepare_cs(report(**{"Obsolete OS": ["Yes", "No", "No", "No", "No"],
                                  "SIEM": ["Implemented", "Not Implemented", "Implemented", "Implemented", "Implemented"]}))
    cs = cs.assign(Environment="Production", **{"Env Source": "Server list"})
    assert reboot.cs_reboot_servers(cs) == {"10.0.1.1"}
    assert reboot.cs_reboot_servers(dl._prepare_cs(report())) == set()             # no such column: nobody
    empty = pd.DataFrame()
    flags = reboot.server_flags(empty, empty, cs=cs).set_index("Device Name")
    assert flags.loc["10.0.1.1", ["Reboot because", "Reboot from"]].tolist() == ["Obsolete operating system",
                                                                                 "CS controls"]
    table = grouping.server_table(empty, empty, cs).set_index("Server")
    assert table.loc["10.0.1.1", ["CS controls missing", "Reboot"]].tolist() == ["Supported OS", "Yes"]
    assert table.loc["10.0.1.2", ["CS controls missing", "Reboot"]].tolist() == ["SIEM", "No"]
    only, _, chosen = schedule.choose_servers(empty, empty, cs, "reboot")
    assert chosen["Device Name"].tolist() == ["10.0.1.1"]
    context = schedule.build_context(APP, empty, empty, cs)
    assert context["reboots"]["Production"] == 1                                    # servers that reboot, per environment
    assert context["per_server"]["10.0.1.1"]["reboot"] and not context["per_server"]["10.0.1.2"]["reboot"]
