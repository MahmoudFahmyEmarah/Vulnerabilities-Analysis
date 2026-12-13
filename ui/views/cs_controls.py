"""CS Controls: does each server meet the mandatory cybersecurity controls?

What counts as a gap is the list in tools/data_loader.CS_GAP_VALUES (an obsolete operating system, a
vulnerability scan that cannot reach or log in to the server, and EDR, antivirus, SIEM, Attivo or the
Qualys agent not implemented) and nothing else. Every other field of the report is shown, not counted.
"""
from __future__ import annotations

import pandas as pd
import streamlit as st

from tools import data_loader as dl
from tools import reboot
from ui import charts, components, state, theme
from workflows import recommend

GAP_STATES = dl.CS_GAP_STATES
PLACE_COLUMNS = ["Device Name", "Host Name", "Applications", "Server Role", "Platform", "Environment"]


def _coverage(long: pd.DataFrame, by: list[str]) -> pd.DataFrame:
    """Coverage per group: implemented / servers in scope (exceptions and not-in-scope are left out)."""
    in_scope = long[long["State"].isin(["Implemented", "Partial", "Gap"])]
    grouped = in_scope.groupby(by).agg(in_scope=("State", "size"),
                                       implemented=("State", lambda s: int((s == "Implemented").sum())),
                                       gaps=("State", lambda s: int(s.isin(GAP_STATES).sum()))).reset_index()
    grouped["coverage"] = grouped["implemented"] / grouped["in_scope"]
    return grouped


def gap_rules(cs: pd.DataFrame) -> pd.DataFrame:
    """One row per control: the report column it reads, what makes a gap, and how many servers have one."""
    rows = []
    for control, (status_column, score_column) in dl.CS_CONTROLS.items():
        present = status_column in cs
        states = cs[f"{control} State"] if f"{control} State" in cs else pd.Series(dtype="string")
        rows.append({
            "Control": control,
            "Report column": status_column,
            "Counts as a gap when it says": dl.cs_gap_rule(control),
            "Score column": score_column if score_column and score_column in cs else "",
            "In this report": "Yes" if present else "No",
            "Servers with a gap": int(states.isin(GAP_STATES).sum()) if present else None,
        })
    return pd.DataFrame(rows)


def server_columns(cs: pd.DataFrame) -> list[str]:
    """The Servers table as it opens: where the server is, its gaps, then every field of the report
    (what the report says for each control and its score, then the fields that are not counted)."""
    columns = PLACE_COLUMNS + [components.SERVER_REBOOT, "Reboot because", "Gaps", "Controls with a gap"]
    for control in dl.cs_controls_in(cs):
        status_column, score_column = dl.CS_CONTROLS[control]
        columns += [status_column] + ([score_column] if score_column else [])
    columns += dl.CS_OTHER_FIELDS + ["Reboot"]
    return [column for column in dict.fromkeys(columns) if column in cs]


def _rules_panel(cs: pd.DataFrame, long: pd.DataFrame) -> None:
    rules = gap_rules(cs)
    with st.expander("What counts as a gap", icon=":material/rule:"):
        st.dataframe(rules, hide_index=True,
                     column_config={"Servers with a gap": st.column_config.NumberColumn(format="%d")})
        notes = ["Only these values make a gap. “Open with Exception”, “Not Applicable”, “Out of Scope” and “Not "
                 "supported and No Alternative Control Implemented” are shown with their own state and are not counted."]
        missing = rules.loc[rules["In this report"] == "No", ["Control", "Report column"]]
        if not missing.empty:
            names = ", ".join(f"{control} (column “{column}”)" for control, column in missing.itertuples(index=False))
            notes.append(f"The loaded report has no column for: {names}. They are counted as soon as a report has it.")
        other = [column for column in dl.CS_OTHER_FIELDS if column in cs]
        if other:
            notes.append(f"Shown in the tables but never counted as a gap: {', '.join(other)}.")
        unknown = long[long["State"] == "Unknown"]
        if not unknown.empty:
            wording = ", ".join(f"{control}: “{status}” ({count:,})" for (control, status), count in
                                unknown.groupby(["Control", "Status"]).size().items())
            notes.append(f"Wording this page does not know, counted neither as a gap nor as covered: {wording}.")
        theme.points(notes)


def _control_detail(cs: pd.DataFrame, long: pd.DataFrame, vulns: pd.DataFrame) -> None:
    gaps = long[long["State"].isin(GAP_STATES)]
    if gaps.empty:
        st.success("No control gaps in this scope.")
        return
    with st.container(border=True):
        theme.title("Close a gap", "Pick a control to see the servers behind it and ask for an onboarding runbook.")
        counts = gaps["Control"].value_counts()
        control = st.selectbox("Control", list(counts.index), key="c_control",
                               format_func=lambda name: f"{name} — {counts[name]:,} servers with a gap")
        rows = gaps[gaps["Control"] == control]
        breakdown = rows["Status"].value_counts()
        theme.badges([(f"{status}: {count:,}", "red") for status, count in breakdown.items()])
        columns = [c for c in ("Device Name", "Host Name", "Applications", "Platform", "Environment", "Status", "Score",
                               "State") if c in rows and rows[c].notna().any()]
        table = rows[columns].rename(columns={"Status": dl.CS_CONTROLS[control][0]})
        if control == "EDR" and "EDR Source" in cs:
            table = table.merge(cs[["Device Name", "EDR Source"]].drop_duplicates("Device Name"), on="Device Name",
                                how="left")
        if components.SERVER_REBOOT in cs:
            table = components.flag_server_reboot(
                table, set(cs.loc[cs[components.SERVER_REBOOT] == reboot.YES, "Device Name"]))
        components.capped_table(table.sort_values(["Applications", "Device Name"]), "c_gap_rows",
                                f"cs_gap_{control.lower().replace(' ', '_')}.csv", height=300,
                                column_config=components.REBOOT_COLUMNS)

    os_mix = ""
    if not vulns.empty:
        affected = vulns[vulns["Device Name"].isin(rows["Device Name"])].drop_duplicates("Device Name")
        os_mix = ", ".join(f"{name}: {count}" for name, count in affected["OS Family"].value_counts().items())
    applications = sorted(map(str, rows["Applications"].dropna().unique()))
    finding = {
        "Control": control,
        "Applications": ", ".join(applications[:10]) + (f" and {len(applications) - 10} more" if len(applications) > 10 else ""),
        "Status Breakdown": ", ".join(f"{status}: {count}" for status, count in breakdown.items()),
        "Operating Systems": os_mix or "not known from the vulnerability report",
        "Servers Affected": str(rows["Device Name"].nunique()),
    }
    components.recommendation_panel(recommend.CS_CONTROL, finding, key=control, servers=rows)


def render() -> None:
    data = state.load()
    vulns, mbss, cs, _ = state.filtered(data)
    theme.hero(
        "CS Controls · cybersecurity control coverage",
        "Security control coverage",
        "Whether each server meets the mandatory cybersecurity controls: a supported operating system, a "
        "vulnerability scan that reaches and logs in to the server, EDR, antivirus, SIEM log forwarding, Attivo and "
        "the Qualys agent. Coverage counts servers where the control applies; exceptions, unsupported and "
        "out-of-scope servers are shown separately.",
        [("Report:", data.files["cs_controls"].name if data.files["cs_controls"] else "not loaded"),
         ("Scope:", state.scope_label())],
    )
    if "cs_controls" in data.errors:
        st.error(data.errors["cs_controls"])
        return
    if cs.empty:
        st.info("No CS Controls data in this scope. Check the sidebar filters or add the report on the Settings page.")
        return

    # Does the server reboot for any of its open findings? Worked out before the page's own filters.
    why = reboot.server_flags(vulns, mbss, cs=cs).set_index("Device Name")
    cs = components.flag_server_reboot(cs, set(why.index)).assign(**{
        "Reboot because": cs["Device Name"].map(why["Reboot because"]).fillna(""),
        "Reboot from": cs["Device Name"].map(why["Reboot from"]).fillna("")})
    with st.container(border=True):
        search, needs = st.columns([1, 1])
        found = components.server_filter(search, cs, state.hostnames(data), "c_server")
        found &= components.reboot_filter(needs, cs, "c_reboot", column=components.SERVER_REBOOT,
                                          label="Server reboot", help=components.SERVER_REBOOT_HELP)
        cs = cs[found]
    if cs.empty:
        st.info("No server in the CS Controls report matches these filters.")
        return

    controls = dl.cs_controls_in(cs)
    long = dl.cs_long(cs)
    per_control = _coverage(long, ["Control"]).set_index("Control").reindex(controls).dropna(subset=["in_scope"])
    clean = int((cs["Gaps"] == 0).sum())
    cards = [{"label": "Servers with no gap", "value": theme.percent(clean, len(cs)), "tone": "primary",
              "sub": f"{clean:,} of {len(cs):,} servers", "progress": clean / len(cs)}]
    for control, row in per_control.iterrows():
        cards.append({"label": control, "value": f"{row['coverage']:.0%}",
                      "sub": f"{int(row['gaps']):,} gaps · {int(row['in_scope']):,} in scope",
                      "progress": row["coverage"], "tone": "alert" if row["coverage"] < 0.8 else ""})
    theme.kpis(cards)
    _rules_panel(cs, long)

    # Stacked, not side by side: both charts have long labels and need the full width on a laptop screen.
    with st.container(border=True):
        theme.title("Status of each control", "Share of servers")
        counts = long.groupby(["Control", "State"]).size().reset_index(name="Servers")
        charts.show(charts.stacked_bars(counts, "Control", "Servers", "State", controls, charts.CS_ORDER,
                                        charts.CS_COLORS, "Share of servers", normalize=True))
    one, two = st.columns([1, 1.4])
    with one, st.container(border=True):
        theme.title("Controls missing per server", "Servers by how many controls have a gap")
        labels = ["None"] + [f"{n} control{'s' if n > 1 else ''}" for n in range(1, len(controls) + 1)]
        missing = cs["Gaps"].clip(0, len(controls)).astype(int).map(dict(enumerate(labels)))
        per_server = missing.value_counts().reindex(labels, fill_value=0).rename_axis("Missing").reset_index(name="Servers")
        charts.show(charts.ranked_bars(per_server, "Missing", "Servers", "Servers", order=labels, headroom=0.3))
    with two, st.container(border=True):
        theme.title("Coverage by environment", "Implemented / servers where the control applies")
        by_env = _coverage(long, ["Environment", "Control"]) if "Environment" in long else pd.DataFrame()
        if by_env.empty:
            st.caption("No environment information in scope.")
        else:
            environments = [name for name in charts.ENV_ORDER if name in set(by_env["Environment"])]
            charts.show(charts.heatmap(by_env, "Control", "Environment", "coverage", controls, environments, "Coverage"))
    with st.container(border=True):
        theme.title("Coverage by application", "The 12 applications with most gaps. Blank = control not in scope.")
        by_app = _coverage(long, ["Applications", "Control"])
        worst = by_app.groupby("Applications")["gaps"].sum().nlargest(12)
        worst = worst[worst > 0]
        if worst.empty:
            st.caption("No gaps in this scope.")
        else:
            charts.show(charts.heatmap(by_app[by_app["Applications"].isin(worst.index)], "Control", "Applications",
                                       "coverage", controls, list(worst.index), "Coverage"))

    with st.container(border=True):
        theme.title("Servers", "One row per server: what the report says for every control, its score, and the gaps")
        only_gaps = st.toggle("Only servers with a gap", value=True, key="c_only_gaps")
        obsolete = reboot.cs_reboot_servers(cs)
        table = cs.assign(Reboot=cs["Device Name"].map(lambda name: reboot.YES if name in obsolete else reboot.NO))
        table = table.drop(columns=[f"{control} State" for control in dl.CS_CONTROLS if control not in controls])
        if only_gaps:
            table = table[table["Gaps"] > 0]
        st.caption("Add or remove columns below: the state worked out per control, the department and the other "
                   "fields of the report are in the list. **Server reboot** says whether the server reboots for any "
                   "of its open findings (a vulnerability, a failed MBSS check or an obsolete operating system); "
                   "Reboot because gives the reasons and Reboot from, in the column list, the reports they come "
                   "from. **Reboot** is about closing the CS gaps alone: Yes only for an obsolete operating system "
                   "(the upgrade ends in a reboot), because onboarding any other control installs an agent or "
                   "changes a setting.")
        components.field_table(table.sort_values("Gaps", ascending=False), "c_servers", "cs_controls_by_server.csv",
                               server_columns(table), height=380, column_config=components.REBOOT_COLUMNS)

    _control_detail(cs, long, vulns)
