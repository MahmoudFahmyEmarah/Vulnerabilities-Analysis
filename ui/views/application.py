"""Application view: one application server by server and fix by fix, with its schedule and email one click away."""
from __future__ import annotations

import re

import pandas as pd
import streamlit as st

import settings
from tools import app_inventory, auth, data_loader as dl, environment as env, grouping, reboot
from tools.saudi_calendar import SaudiCalendar
from ui import account, app_scope, charts, components, handoff, state, theme
from ui.views import schedule as schedule_view
from workflows import recommend
from workflows import schedule as workflow

TOPICS = ["Vulnerabilities", "MBSS", "CS controls"]
_RESTART_TONE = {"Host reboot": "red", "Service restart": "orange", "No restart": "gray", "–": "gray"}
_CS_TONE = {"Implemented": "", "Partial": "orange", "Gap": "red", "Exception": "gray", "Not in scope": "gray",
            "Not supported": "gray", "Unknown": "gray"}
_LEVEL_TONE = {"Low": "gray", "Medium": "orange", "High": "red"}


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", str(text)).strip("_").lower() or "application"


def _applications(vulns: pd.DataFrame, mbss: pd.DataFrame, cs: pd.DataFrame, devices: pd.DataFrame) -> list[str]:
    """Applications with pending work first (most findings past SLA at the top), then the rest by name."""
    ranked = schedule_view._applications(vulns, mbss, cs)
    known = set(ranked)
    rest = sorted((app for app in devices["Applications"].dropna().unique() if app not in known), key=str.casefold) \
        if not devices.empty else []
    return ranked + rest


def _part(frame: pd.DataFrame, application: str) -> pd.DataFrame:
    return frame[frame["Applications"] == application] if not frame.empty else frame


def _when(value) -> str:
    return f"{value:%a %d %b %H:%M}"


# ------------------------------------------------------------------ the report's fix ----
def _show_fix(fix: dict, one_server: pd.DataFrame | None = None) -> None:
    """What the report itself says about the fix: packages, patches, paths, commands and solution text."""
    packages = one_server if one_server is not None and not one_server.empty else fix["packages"]
    if not packages.empty:
        with st.expander(f"Packages to update ({len(packages):,})", expanded=len(packages) <= 12):
            st.dataframe(packages, hide_index=True, height=min(330, 38 + 35 * len(packages)))
    if not fix["patches"].empty:
        with st.expander(f"Windows patches the scan reports missing ({len(fix['patches']):,})"):
            st.dataframe(fix["patches"], hide_index=True, height=min(330, 38 + 35 * len(fix["patches"])))
    if not fix["paths"].empty:
        with st.expander(f"Where the scan found it ({len(fix['paths']):,} path(s))", expanded=len(fix["paths"]) <= 8):
            st.dataframe(fix["paths"], hide_index=True, height=min(330, 38 + 35 * len(fix["paths"])),
                         column_config={"Path": st.column_config.TextColumn(width="large")})
    if fix["commands"]:
        st.markdown("**Commands, built from the packages the report names**")
        st.code("\n".join(fix["commands"]), language="bash")
        st.caption("Check them against your patching procedure and run them in development first.")
    if fix["advisories"]:
        shown = ", ".join(fix["advisories"][:12])
        more = f" and {len(fix['advisories']) - 12} more" if len(fix["advisories"]) > 12 else ""
        st.caption(f"Vendor advisories closed by this fix: {shown}{more}.")
    for title, text, servers in fix["solutions"]:
        with st.expander(f"The report's solution: {title[:110]} ({servers:,} server(s))"):
            st.text(text[:4000])


# -------------------------------------------------------------------- group details ----
def _vulnerability_group(application: str, key: str, label: str, rows: pd.DataFrame, total_servers: int,
                         hostnames: dict[str, str]) -> None:
    fix = grouping.report_fix(rows)
    restart = grouping.RESTART_LABEL[grouping._restart(rows[grouping.RESTART])]
    with st.container(border=True):
        theme.title("Selected group")
        st.markdown(f"#### {label}")
        breached = int(rows["SLA Status"].eq("Breached").sum())
        theme.badges([(grouping._worst(rows["Severity"], charts.SEVERITY_ORDER), "solid"),
                      (f"{rows['Device Name'].nunique():,} servers", "gray"), (f"{len(rows):,} findings", "gray"),
                      (f"{breached:,} past SLA", "red" if breached else "gray"), (restart, _RESTART_TONE[restart])])
        theme.points(grouping.group_insights(rows, total_servers, fix))
        st.markdown(f"**What closes it.** {grouping.fix_text(key, label)}")
        _show_fix(fix)
        left, right = st.columns(2)
        with left:
            theme.title("Servers affected")
            servers = rows.assign(_late=rows["SLA Status"].eq("Breached")).groupby(["Device Name", "Environment"]).agg(
                Findings=("Title", "size"), **{"Past SLA": ("_late", "sum"), "Oldest (days)": ("Ageing in Days", "max")}
            ).reset_index().rename(columns={"Device Name": "Server"})
            servers.insert(1, "Host name", servers["Server"].map(hostnames).fillna(""))
            st.dataframe(servers.sort_values(["Past SLA", "Findings"], ascending=False), hide_index=True, height=300)
        with right:
            theme.title("Findings in this group")
            findings = rows.assign(_late=rows["SLA Status"].eq("Breached")).groupby("Title").agg(
                Servers=("Device Name", "nunique"), **{"Past SLA": ("_late", "sum"),
                                                       "Oldest (days)": ("Ageing in Days", "max")}
            ).reset_index().rename(columns={"Title": "Finding"})
            st.dataframe(findings.sort_values(["Servers", "Past SLA"], ascending=False), hide_index=True, height=300,
                         column_config={"Finding": st.column_config.TextColumn(width="large")})
    st.caption("The AI recommendation below is for the whole group: one answer for every finding in it."
               if rows["Title"].nunique() > 1 else "This group is one finding, so the recommendation is the "
               "same one as on the Vulnerabilities page.")
    components.recommendation_panel(recommend.VULNERABILITY, grouping.group_finding(application, label, key, rows, fix),
                                    key=f"group-{_slug(application)}-{_slug(key)}", servers=rows)


def _mbss_group(application: str, family: str, rows: pd.DataFrame, total_servers: int,
                hostnames: dict[str, str]) -> None:
    with st.container(border=True):
        theme.title("Selected control family")
        st.markdown(f"#### {family}")
        theme.badges([(grouping._worst(rows["Criticality"], charts.SEVERITY_ORDER), "solid"),
                      (f"{rows['Device Name'].nunique():,} servers", "gray"),
                      (f"{len(rows):,} failed checks", "gray"),
                      (f"{rows['Control Description'].nunique():,} controls", "gray")])
        theme.points(grouping.family_insights(rows, total_servers))
        st.markdown(f"**What closes it.** {grouping.family_fix(family)}")
        theme.title("Controls and the baseline's own remediation")
        st.dataframe(grouping.mbss_fix(rows), hide_index=True, height=330,
                     column_config={"Control": st.column_config.TextColumn(width="large"),
                                    "Remediation": st.column_config.TextColumn(width="large")})
        theme.title("Servers affected")
        servers = rows.groupby(["Device Name", "Environment"]).agg(
            **{"Failed checks": ("Control Description", "size"), "Longest failing (days)": ("Days Failing", "max")}
        ).reset_index().rename(columns={"Device Name": "Server"})
        servers.insert(1, "Host name", servers["Server"].map(hostnames).fillna(""))
        st.dataframe(servers.sort_values("Failed checks", ascending=False), hide_index=True, height=260)
    components.recommendation_panel(recommend.MBSS, grouping.family_finding(application, family, rows),
                                    key=f"family-{_slug(application)}-{_slug(family)}", servers=rows)


def _cs_group(application: str, control: str, cs: pd.DataFrame, vulns: pd.DataFrame) -> None:
    column = f"{control} State"
    rows = cs[cs[column].isin(grouping.GAP_STATES)]
    with st.container(border=True):
        theme.title("Selected control")
        st.markdown(f"#### {control}")
        breakdown = rows[column].value_counts()
        theme.badges([(f"{state_name}: {count:,}", _CS_TONE.get(state_name, "gray"))
                      for state_name, count in breakdown.items()])
        st.markdown(f"**What closes it.** {grouping.CS_FIX.get(control, 'Onboard the server to the control.')}")
        source = grouping.CS_CONTROLS[control][0]     # the report's own wording for this control
        columns = [c for c in ("Device Name", "Host Name", "Environment", source, column) if c in rows]
        st.dataframe(rows[columns].rename(columns={"Device Name": "Server", source: "Report status", column: "State"}),
                     hide_index=True, height=min(330, 38 + 35 * len(rows)))
    os_mix = ""
    if not vulns.empty:
        affected = vulns[vulns["Device Name"].isin(rows["Device Name"])].drop_duplicates("Device Name")
        os_mix = ", ".join(f"{name}: {count}" for name, count in affected["OS Family"].value_counts().items())
    finding = {"Control": control, "Applications": application,
               "Status Breakdown": ", ".join(f"{name}: {count}" for name, count in breakdown.items()),
               "Operating Systems": os_mix or "not known from the vulnerability report",
               "Servers Affected": str(rows["Device Name"].nunique())}
    components.recommendation_panel(recommend.CS_CONTROL, finding, key=control, servers=rows)


# ------------------------------------------------------------------------- tabs ----
def _server_detail(address: str, summary: pd.Series, vulns: pd.DataFrame, mbss: pd.DataFrame, cs: pd.DataFrame) -> None:
    found, failed = vulns[vulns["Device Name"] == address], mbss[mbss["Device Name"] == address]
    with st.container(border=True):
        theme.title("Selected server")
        st.markdown(f"#### {address}" + (f" · {summary['Host name']}" if summary["Host name"] else ""))
        theme.badges([(summary["Environment"] or "Environment unknown",
                       "solid" if summary["Environment"] == env.PROD else "orange"),
                      (summary["OS"] or "OS unknown", ""),
                      (f"{int(summary['Vulnerabilities']):,} vulnerabilities", "gray"),
                      (f"{int(summary['Past SLA']):,} past SLA", "red" if summary["Past SLA"] else "gray"),
                      (f"{int(summary['MBSS failed']):,} failed MBSS checks", "gray"),
                      (f"{int(summary['CS gaps']):,} CS gaps", "red" if summary["CS gaps"] else "gray"),
                      components.reboot_badge(summary["Reboot"] == reboot.YES)])
        if summary["Reboot because"]:
            st.caption(f"**Reboot.** {summary['Reboot because']}.")

        theme.title("Vulnerabilities by kind of fix", "Each row is one piece of work on this server.")
        if found.empty:
            st.caption("No open vulnerability on this server.")
        else:
            groups = grouping.vulnerability_groups(found)
            groups["What closes it"] = [grouping.fix_text(key, label)
                                        for key, label in zip(groups[grouping.GROUP_KEY], groups["Group"])]
            st.dataframe(groups.drop(columns=["Servers", grouping.GROUP_KEY]), hide_index=True,
                         height=min(330, 38 + 35 * len(groups)),
                         column_config={"What closes it": st.column_config.TextColumn(width="large")})
            label = st.selectbox("Show the report's fix for", list(groups["Group"]), key=f"a_server_group::{address}")
            rows = found[found[grouping.GROUP] == label]
            _show_fix(grouping.report_fix(rows), grouping.server_packages(rows))
            with st.expander(f"The {len(rows):,} finding(s) of this group on this server"):
                columns = [c for c in ("Title", "Severity", "SLA Status", "Ageing in Days", "Port Number",
                                       "Date First Found") if c in rows]
                st.dataframe(rows[columns].sort_values("Ageing in Days", ascending=False), hide_index=True, height=300,
                             column_config={"Title": st.column_config.TextColumn(width="large")})

        theme.title("Failed MBSS checks by control family")
        if failed.empty:
            st.caption("No failed MBSS check on this server.")
        else:
            families = grouping.mbss_groups(failed).drop(columns="Servers")
            families["What closes it"] = families["Group"].map(grouping.family_fix)
            st.dataframe(families, hide_index=True, height=min(330, 38 + 35 * len(families)),
                         column_config={"What closes it": st.column_config.TextColumn(width="large")})
            family = st.selectbox("Show the controls of", list(families["Group"]), key=f"a_server_family::{address}")
            controls = failed[failed[grouping.FAMILY] == family]
            table = grouping.mbss_fix(controls).drop(columns="Servers")
            st.dataframe(table, hide_index=True, height=min(330, 38 + 35 * len(table)),
                         column_config={"Control": st.column_config.TextColumn(width="large"),
                                        "Remediation": st.column_config.TextColumn(width="large")})

        theme.title("CS controls")
        if cs.empty or address not in set(cs["Device Name"]):
            st.caption("This server is not in the CS Controls report.")
        else:
            row = cs[cs["Device Name"] == address].iloc[0]
            theme.badges([(f"{control}: {row.get(f'{control} State')}", _CS_TONE.get(row.get(f"{control} State"), "gray"))
                          for control in grouping.CS_CONTROLS
                          if row.get(f"{control} State") not in (None, dl.NOT_REPORTED)])
            for control in grouping.cs_gap_names(row):
                st.markdown(f"- **{control}.** {grouping.CS_FIX.get(control, '')}")
    st.caption("For an AI recommendation that covers a whole group, open the group under **By issue group**.")


def _tab_servers(application: str, vulns: pd.DataFrame, mbss: pd.DataFrame, cs: pd.DataFrame, servers: pd.DataFrame,
                 hostnames: dict[str, str]) -> None:
    st.caption("One row per server of this application. Select a server to see everything open on it, grouped by "
               "the kind of fix, with the fix the report gives.")
    event = components.capped_table(
        servers, f"a_servers::{application}", f"servers_{_slug(application)}.csv", height=min(460, 38 + 35 * len(servers)),
        on_select="rerun", selection_mode="single-row",
        column_config={"Kinds of findings": st.column_config.TextColumn(width="large"),
                       "MBSS families": st.column_config.TextColumn(width="large"),
                       "Reboot": st.column_config.TextColumn(help=components.REBOOT_HELP)})
    picked = components.selected_row(event)
    if picked is not None and picked < len(servers):
        row = servers.iloc[picked]
        _server_detail(row["Server"], row, vulns, mbss, cs)


def _tab_groups(application: str, vulns: pd.DataFrame, mbss: pd.DataFrame, cs: pd.DataFrame, servers: pd.DataFrame,
                hostnames: dict[str, str]) -> None:
    available = [name for name, frame in zip(TOPICS, (vulns, mbss, cs)) if not frame.empty]
    if not available:
        st.info("Nothing is open for this application.")
        return
    topic = st.segmented_control("Check", available, default=available[0], key="a_topic") or available[0]
    total = len(servers)
    if topic == "Vulnerabilities":
        groups = grouping.vulnerability_groups(vulns)
        groups["What closes it"] = [grouping.fix_text(key, label)
                                    for key, label in zip(groups[grouping.GROUP_KEY], groups["Group"])]
        if len(groups) > 1:
            with st.container(border=True):
                theme.title("Fix groups by servers affected", f"Top {min(10, len(groups))}: one bar is one piece of work")
                charts.show(charts.ranked_bars(groups.head(10), "Group", "Servers", "Servers affected"))
        st.caption("Findings that one fix closes are one group. Select a group for its analysis, the fix the "
                   "report gives and an AI recommendation.")
        event = st.dataframe(groups.drop(columns=grouping.GROUP_KEY), hide_index=True, on_select="rerun",
                             selection_mode="single-row", key=f"a_vuln_groups::{application}",
                             height=min(400, 38 + 35 * len(groups)),
                             column_config={"What closes it": st.column_config.TextColumn(width="large")})
        picked = components.selected_row(event)
        if picked is not None and picked < len(groups):
            row = groups.iloc[picked]
            _vulnerability_group(application, row[grouping.GROUP_KEY], row["Group"],
                                 vulns[vulns[grouping.GROUP_KEY] == row[grouping.GROUP_KEY]], total, hostnames)
    elif topic == "MBSS":
        families = grouping.mbss_groups(mbss)
        families["What closes it"] = families["Group"].map(grouping.family_fix)
        st.caption("Failed baseline checks of the same family are usually one hardening change. Select a family "
                   "for its controls, the baseline's remediation and an AI recommendation.")
        event = st.dataframe(families, hide_index=True, on_select="rerun", selection_mode="single-row",
                             key=f"a_mbss_groups::{application}", height=min(400, 38 + 35 * len(families)),
                             column_config={"What closes it": st.column_config.TextColumn(width="large")})
        picked = components.selected_row(event)
        if picked is not None and picked < len(families):
            family = families.iloc[picked]["Group"]
            _mbss_group(application, family, mbss[mbss[grouping.FAMILY] == family], total, hostnames)
    else:
        controls = grouping.cs_groups(cs)
        if controls.empty:
            st.success("Every CS control that applies is in place on this application's servers.")
            return
        st.caption("Select a control to see the servers that lack it and ask for an onboarding runbook.")
        event = st.dataframe(controls, hide_index=True, on_select="rerun", selection_mode="single-row",
                             key=f"a_cs_groups::{application}", height=38 + 35 * len(controls),
                             column_config={"Fix": st.column_config.TextColumn(width="large")})
        picked = components.selected_row(event)
        if picked is not None and picked < len(controls):
            _cs_group(application, controls.iloc[picked]["Control"], cs, vulns)


def _tab_schedule(application: str, vulns: pd.DataFrame, mbss: pd.DataFrame, cs: pd.DataFrame, policies: dict,
                  calendar: SaudiCalendar) -> None:
    if st.session_state.get("a_servers") not in workflow.SERVER_CHOICES:
        st.session_state["a_servers"] = "all"
    which = st.segmented_control("Servers to plan", list(workflow.SERVER_CHOICES), key="a_servers",
                                 format_func=workflow.SERVER_CHOICES.get) or "all"
    context, _, plan = workflow.recommended_plan(application, vulns, mbss, cs, calendar, policies, which=which)
    if plan is None:
        st.info("This application has no pending work to schedule." if which == "all" else
                f"No server of this application matches “{workflow.SERVER_CHOICES[which]}”.")
        return
    approval = handoff.approved(application, workflow.pending_servers(vulns, mbss, cs), calendar.now())
    shown = approval["plan"] if approval else plan
    if approval:
        st.success(f"Approved by {approval['by']} on {_when(approval['at'])}. The email for this application "
                   "carries this schedule.", icon=":material/task_alt:")
    else:
        st.caption("This is the recommended schedule, built from the amount of work on each server. It is a "
                   "proposal until someone approves it on the Fix Schedule page; until then the email calls it "
                   "recommended.")
    effort = workflow.effort(context, policies)
    rows = [{"Environment": environment, "Servers": numbers["servers"], "Restarts": numbers["reboots"],
             "Work (hours)": round(numbers["minutes"] / 60, 1), "Per server (min)": numbers["average_minutes"],
             "Complexity": numbers["level"]}
            for environment, numbers in effort.items() if numbers["servers"]]
    left, right = st.columns([1.3, 1])
    with left, st.container(border=True):
        theme.title("How much work it is", "From the kinds of fix on each server, not just the number of findings. "
                                           "Hours add up every server; servers are worked in parallel.")
        st.dataframe(pd.DataFrame(rows), hide_index=True)
    with right, st.container(border=True):
        theme.title("When it may happen")
        theme.points(workflow.environment_advice(context, policies))
    with st.container(border=True):
        theme.title("Waves", "Riyadh time. Development first, production outside working hours.")
        table = workflow.wave_table(shown)
        st.dataframe(table.assign(Starts=table["Starts"].map(_when), Ends=table["Ends"].map(_when)), hide_index=True,
                     column_config={"Work": st.column_config.TextColumn(width="large")})
        st.markdown(f"**{shown.get('summary', '')}**")
        for risk in shown.get("risks", []):
            st.markdown(f"- {risk}")


# ------------------------------------------------------- the application's own server list ----
def _read_upload(application: str) -> tuple[pd.DataFrame | None, list[str]]:
    """The server list the user is offering: an uploaded sheet, or pasted addresses."""
    left, right = st.columns(2)
    revision = st.session_state.get("a_inventory_rev", 0)     # a new number empties both boxes after a save
    uploaded = left.file_uploader("Upload the server list (.xlsx or .csv)", type=["xlsx", "xlsm", "csv"],
                                  key=f"a_inventory_file::{application}::{revision}",
                                  help="One row per server. It needs a column of IP addresses; columns named Host "
                                       "name, Environment (production or development) and Role are read too.")
    pasted = right.text_area("or paste the server addresses", key=f"a_inventory_text::{application}::{revision}",
                             height=110,
                             placeholder="One address per line, or any text that contains them")
    left.download_button("Download a template", app_inventory.template(), file_name="application_inventory_template.csv",
                         mime="text/csv", key=f"a_inventory_template::{application}")
    try:
        if uploaded is not None:
            return app_inventory.parse_upload(uploaded.getvalue(), uploaded.name)
        if pasted and pasted.strip():
            return app_inventory.parse_text(pasted)
    except app_inventory.InventoryError as error:
        st.error(str(error))
    return None, []


def _can_decide() -> bool:
    """Who may confirm waiting servers and make a list the source of truth."""
    return account.is_admin() or not auth.enabled()


def _upload_limit(application: str, truth: bool) -> set[str] | None:
    """The applications whose servers the signed-in user may add to this list without an admin (None: any).

    For a list that is the source of truth every page follows it, so a limited user adds only servers the
    reports already give this application (or do not know); anything else waits for an admin.
    """
    access = account.access()
    if access is None:
        return None
    return {application} if truth else set(access["applications"])


def _waiting_note(count: int, truth: bool) -> str:
    if truth:
        return (f"{count:,} of these servers are filed under another application in the reports. This list is the "
                "source of truth for every page, so they are stored and wait for an admin to confirm them; the "
                "others count at once.")
    return (f"{count:,} of these servers belong, in the reports, to applications outside your account's limit. "
            "They are stored and wait for an admin to confirm them; the others count at once.")


def _edit_list(application: str, chosen: app_scope.Scope, stored: pd.DataFrame, listing: pd.DataFrame) -> None:
    """The stored list as a table that can be edited in place: change a cell, add a row, delete rows."""
    columns = app_inventory.UPLOAD_COLUMNS
    active = stored[stored["Status"] == app_inventory.ACTIVE]
    if len(chosen.listed) != len(active):    # some rows do not count for this user: saving would drop them
        st.dataframe(listing[columns + [app_scope.LISTED_IN]], hide_index=True, height=min(260, 38 + 35 * len(listing)))
        st.caption("This list has servers your account cannot see, so it cannot be edited here. Replace it with "
                   "an upload below, or ask an admin.")
        return
    revision = st.session_state.get("a_inventory_rev", 0)
    shown = listing[columns + [app_scope.LISTED_IN]].reset_index(drop=True)
    shown["Environment"] = shown["Environment"].where(shown["Environment"].astype(str).ne(""), None)
    edited = st.data_editor(
        shown, num_rows="dynamic", hide_index=True, key=f"a_inventory_edit::{application}::{revision}",
        height=min(330, 74 + 35 * len(shown)), disabled=[app_scope.LISTED_IN],
        column_config={
            "IP": st.column_config.TextColumn(required=True, help="The server's IPv4 address."),
            "Environment": st.column_config.SelectboxColumn(options=[env.PROD, env.DEV],
                                                            help="Empty: the dashboard's own rules decide."),
            app_scope.LISTED_IN: st.column_config.TextColumn(help="Filled in after saving.")})
    before = shown[columns].fillna("").astype(str)
    after = edited[columns].fillna("").astype(str)
    after = after.assign(**{column: after[column].str.strip() for column in columns})
    after = after[app_inventory.filled_rows(after)].reset_index(drop=True)
    if after.equals(before):
        st.caption("Edit a cell, add a server in the empty row at the bottom, or tick rows and delete them. "
                   "Nothing is stored until you save.")
        return
    invalid = app_inventory.invalid_addresses(after["IP"])
    if invalid:
        st.error("Not a valid IPv4 address: " + ", ".join(invalid[:5]) + (" …" if len(invalid) > 5 else ""))
        return
    try:
        servers, notes = app_inventory.clean_rows(after)
    except app_inventory.InventoryError as error:
        st.error(f"{error} To delete the whole list, use Remove the inventory below.")
        return
    for note in notes:
        st.caption(f":material/info: {note}")
    known = app_scope.report_applications(state.everything())
    waiting = app_inventory.needs_confirmation(servers, known, _upload_limit(application, chosen.truth))
    added, removed = set(servers["IP"]) - set(before["IP"]), set(before["IP"]) - set(servers["IP"])
    st.caption(f"Not saved yet: {len(servers):,} server(s) in the list, {len(added):,} added, {len(removed):,} removed."
               + (" Every page follows this list, so the change shows everywhere after saving." if chosen.truth else ""))
    if waiting:
        st.warning(_waiting_note(len(waiting), chosen.truth), icon=":material/hourglass_top:")
    save, discard, _ = st.columns([1.3, 1.3, 4])
    if save.button("Save the changes", type="primary", icon=":material/save:", width="stretch",
                   key=f"a_inventory_edit_save::{application}"):
        rows = app_inventory.save(application, servers, account.name() or "the dashboard user", waiting,
                                  confirmed=account.access() is None, keep_waiting=True)
        auth.audit("application inventory edited", account.name(), application=application, servers=len(rows),
                   added=len(added), removed=len(removed), waiting=len(waiting))
        st.session_state.update(
            a_inventory_message=f"Saved: {len(added):,} server(s) added, {len(removed):,} removed"
                                + (f"; {len(waiting):,} wait for an admin." if waiting else "."),
            a_inventory_open=True, a_inventory_rev=revision + 1)
        st.rerun()
    if discard.button("Discard the changes", width="stretch", key=f"a_inventory_edit_discard::{application}"):
        st.session_state.update(a_inventory_open=True, a_inventory_rev=revision + 1)
        st.rerun()


def _truth_block(application: str, chosen: app_scope.Scope) -> None:
    """Whether this list is the application's source of truth, what that changes, and the switch for admins."""
    known = app_scope.report_applications(state.everything())
    moving_in = [address for address in chosen.comparison.get("inventory_only", ()) if address in known]
    moving_out = chosen.comparison.get("report_only", ())
    bucket = app_inventory.not_listed(application)
    with st.container(border=True):
        theme.title("Source of truth", "Whether every page takes this application's servers from this list")
        if chosen.truth:
            theme.badges([("This list is the source of truth", "solid")])
            st.caption(f"Every page takes the servers of {application} from this list, not from the reports' "
                       f"label. {len(moving_in):,} server(s) the reports file under another application count as "
                       f"{application}. {len(moving_out):,} server(s) the reports file under {application} that the "
                       f"list leaves out are shown as “{bucket}”: they stay visible, they just no longer count as "
                       "this application. A server added later that the reports file under another application "
                       "counts once an admin has confirmed it.")
        else:
            theme.badges([("The reports are the source of truth", "gray")])
            st.caption("Today this list is a choice on this page, Fix Schedule and Email report (Servers from, "
                       "above); every other page files servers as the reports do. As the source of truth, every "
                       f"page would take the servers of {application} from this list: {len(moving_in):,} server(s) "
                       f"would move in from other applications, and {len(moving_out):,} the list leaves out would "
                       f"be shown as “{bucket}”.")
        if not _can_decide():
            st.caption("Only an admin can change this.")
            return
        label = "Stop using it as the source of truth" if chosen.truth else "Make it the source of truth"
        if st.button(label, type="secondary" if chosen.truth else "primary", icon=":material/verified:",
                     key=f"a_inventory_truth::{application}"):
            try:
                app_inventory.set_truth(application, not chosen.truth, account.name() or "admin")
            except app_inventory.InventoryError as error:
                st.error(str(error))
                return
            auth.audit("application inventory source of truth", account.name(), application=application,
                       on=not chosen.truth)
            st.session_state.update(
                a_inventory_message=(f"The inventory of {application} is now the source of truth: every page takes "
                                     "its servers from this list." if not chosen.truth else
                                     f"The reports are the source of truth for {application} again."),
                a_inventory_open=True)
            st.session_state.pop(f"a_source::{application}", None)
            st.rerun()


def _inventory_panel(application: str, chosen: app_scope.Scope) -> None:
    """Upload, edit and remove the application's own server list; admins confirm rows that wait and decide
    whether the list is the application's source of truth."""
    stored = app_inventory.servers_of(application, active_only=False)
    title = (f"Application server inventory · {len(chosen.listed):,} server(s) stored" if chosen.has_inventory
             else "Application server inventory · none stored yet")
    if chosen.truth:
        title += " · source of truth"
    with st.expander(title, icon=":material/inventory_2:", expanded=bool(st.session_state.pop("a_inventory_open", False))):
        st.caption("When the reports file a server under the wrong application, leave one out or still list one "
                   "that has left, upload this application's own server list here. It is stored in "
                   f"{app_inventory.inventory_file().name} and stays the reference until it is replaced. Then choose "
                   "above, under Servers from, whether this application's servers come from the report, from this "
                   "inventory or from both. An admin can also make the list the source of truth, so that every "
                   "page uses it.")
        message = st.session_state.pop("a_inventory_message", None)
        if message:
            st.success(message, icon=":material/check_circle:")

        if chosen.has_inventory:
            compared = chosen.comparison
            theme.badges([(f"In the report and the inventory: {len(compared['both']):,}", "solid"),
                          (f"In the inventory only: {len(compared['inventory_only']):,}", "orange"),
                          (f"In the report only: {len(compared['report_only']):,}", "gray")])
            st.caption("**Inventory only**: the reports file these servers under another application, or do not "
                       "list them. **Report only**: the reports file them under this application, the inventory "
                       "does not list them.")
            latest = stored.iloc[-1]
            listing = chosen.listed.assign(**{app_scope.LISTED_IN: chosen.listed["IP"].map(chosen.listed_in)})
            _edit_list(application, chosen, stored, listing)
            if compared["report_only"]:
                with st.expander(f"The {len(compared['report_only']):,} server(s) only the report lists"):
                    st.code(", ".join(compared["report_only"]), language=None, wrap_lines=True)
            st.caption(f"Stored by {latest['Uploaded by']} on {latest['Uploaded at']}.")
            _truth_block(application, chosen)

        if not chosen.waiting.empty:
            count = len(chosen.waiting)
            st.warning(f"{count:,} server(s) wait for an admin. The reports file them under another application, "
                       "so they count only after an admin confirms they belong to this one.",
                       icon=":material/hourglass_top:")
            st.dataframe(chosen.waiting[["IP", "Host name", "Uploaded by", "Uploaded at"]], hide_index=True,
                         height=min(220, 38 + 35 * count))
            if _can_decide():
                yes, no, _ = st.columns([1.3, 1.3, 4])
                if yes.button("Confirm them", type="primary", key=f"a_inventory_confirm::{application}", width="stretch"):
                    done = app_inventory.confirm(application, chosen.waiting["IP"], account.name() or "admin")
                    auth.audit("application inventory confirmed", account.name(), application=application, servers=done)
                    st.session_state.update(a_inventory_message=f"{done:,} server(s) confirmed.", a_inventory_open=True)
                    st.rerun()
                if no.button("Reject them", key=f"a_inventory_reject::{application}", width="stretch"):
                    done = app_inventory.reject(application, chosen.waiting["IP"])
                    auth.audit("application inventory rejected", account.name(), application=application, servers=done)
                    st.session_state.update(a_inventory_message=f"{done:,} server(s) removed from the inventory.",
                                            a_inventory_open=True)
                    st.rerun()

        theme.title("Replace the inventory" if not stored.empty else "Add the inventory",
                    "The new list replaces the stored one for this application.")
        servers, notes = _read_upload(application)
        if servers is not None:
            for note in notes:
                st.caption(f":material/info: {note}")
            access = account.access()
            known = app_scope.report_applications(state.everything())
            waiting = app_inventory.needs_confirmation(servers, known, _upload_limit(application, chosen.truth))
            elsewhere = [address for address in servers["IP"] if known.get(address) not in (None, application)]
            unknown = [address for address in servers["IP"] if address not in known]
            st.dataframe(servers, hide_index=True, height=min(240, 38 + 35 * len(servers)))
            st.caption(f"{len(servers):,} server(s) read. Filed under another application in the reports: "
                       f"{len(elsewhere):,}. Not in the loaded reports at all: {len(unknown):,}.")
            if waiting:
                st.warning(_waiting_note(len(waiting), chosen.truth), icon=":material/hourglass_top:")
            if st.button(f"Save as the inventory of {application}", type="primary", icon=":material/save:",
                         key=f"a_inventory_save::{application}"):
                rows = app_inventory.save(application, servers, account.name() or "the dashboard user", waiting,
                                          confirmed=access is None)
                auth.audit("application inventory saved", account.name(), application=application, servers=len(rows),
                           waiting=len(waiting))
                active = len(rows) - len(waiting)
                if active and not chosen.truth:
                    app_scope.remember(application, app_scope.BOTH if app_scope.remembered(application) == app_scope.REPORT
                                       else app_scope.remembered(application))
                st.session_state.update(
                    a_inventory_message=f"Saved {len(rows):,} server(s) as the inventory of {application}"
                                        + (f"; {len(waiting):,} wait for an admin." if waiting else ".")
                                        + (" Servers from is now set to Both." if active and not chosen.truth else ""),
                    a_inventory_open=True, a_inventory_rev=st.session_state.get("a_inventory_rev", 0) + 1)
                st.session_state.pop(f"a_source::{application}", None)
                st.rerun()

        if not stored.empty:
            left, right, _ = st.columns([1.6, 1.6, 3])
            left.download_button("Download the stored list", stored.to_csv(index=False).encode("utf-8-sig"),
                                 file_name=f"inventory_{_slug(application)}.csv", mime="text/csv",
                                 key=f"a_inventory_download::{application}", width="stretch")
            with right.popover("Remove the inventory", icon=":material/delete:", width="stretch"):
                st.write(f"Delete the stored server list of {application}? Its servers then come from the report "
                         "again" + (", on every page." if chosen.truth else "."))
                if st.button("Yes, remove it", key=f"a_inventory_remove::{application}"):
                    done = app_inventory.remove(application)
                    auth.audit("application inventory removed", account.name(), application=application, servers=done)
                    app_scope.remember(application, app_scope.REPORT)
                    st.session_state.update(a_inventory_message=f"The inventory of {application} was removed.",
                                            a_inventory_open=True)
                    st.session_state.pop(f"a_source::{application}", None)
                    st.rerun()


# ------------------------------------------------------------------------- page ----
def render() -> None:
    data = state.load()
    vulns, mbss, cs, devices = state.filtered(data)
    policies = settings.load_policies()
    calendar = SaudiCalendar(policies)
    hostnames = state.hostnames(data)
    theme.hero(
        "Application view · server by server",
        "One application, every server",
        "Pick an application to see its vulnerabilities, failed MBSS checks and CS control gaps on each server. "
        "Similar findings are grouped by the fix that closes them, with the fix the report already gives and an "
        "AI recommendation for the group. From here the fix schedule and the email are one click away.",
        [("Scope:", state.scope_label()), ("Now in Riyadh:", f"{calendar.now():%a %d %b %H:%M}")],
    )
    for message in data.errors.values():
        st.error(message)
    applications = _applications(vulns, mbss, cs, devices)
    # an application that so far exists only as an uploaded inventory can be opened too
    applications += [name for name in app_scope.applications_with_inventory() if name not in applications]
    if not applications:
        st.info("No application in this scope. Check the sidebar filters or add the reports on the Settings page.")
        return
    if st.session_state.get("a_app") not in applications:
        st.session_state.pop("a_app", None)

    with st.container(border=True):
        one, two, three = st.columns([2, 1.8, 2])
        application = one.selectbox("Application", applications, key="a_app",
                                    help="Applications with findings past SLA come first.")
        source = app_scope.picker(two, application, app_scope.available(application), "a_source")
        chosen = app_scope.scope(data, application, source, filtered=(vulns, mbss, cs, devices))
        if not chosen.has_inventory:
            two.caption("Servers come from the report. Upload this application's own server list below to "
                        "choose.")
        hostnames = {**hostnames, **chosen.hostnames}
        app_vulns = grouping.with_groups(chosen.vulns)
        app_mbss = grouping.with_families(chosen.mbss)
        app_cs, app_devices = chosen.cs, chosen.devices
        servers = grouping.server_table(app_vulns, app_mbss, app_cs, app_devices, hostnames)
        if chosen.has_inventory:
            servers.insert(2, app_scope.LISTED_IN, servers["Server"].map(chosen.listed_in))
        whole = (app_vulns, app_mbss, app_cs)     # the schedule is always for the whole application
        search = pd.DataFrame({"Device Name": servers["Server"]})
        keep = set(search.loc[components.server_filter(three, search, hostnames, "a_server"), "Device Name"])
    _inventory_panel(application, chosen)
    if servers.empty:
        st.info("This application has no server in the loaded reports. Upload its server list above."
                if not chosen.has_inventory else "No server of this application is in this scope.")
        return
    if len(keep) < len(servers):   # a server search narrows every part of the page
        servers = servers[servers["Server"].isin(keep)].reset_index(drop=True)
        app_vulns = app_vulns[app_vulns["Device Name"].isin(keep)] if not app_vulns.empty else app_vulns
        app_mbss = app_mbss[app_mbss["Device Name"].isin(keep)] if not app_mbss.empty else app_mbss
        app_cs = app_cs[app_cs["Device Name"].isin(keep)] if not app_cs.empty else app_cs
        if servers.empty:
            st.info("No server of this application matches the search.")
            return

    production = int(servers["Environment"].eq(env.PROD).sum())
    breached = int(servers["Past SLA"].sum())
    reboots = int(servers["Reboot"].eq(reboot.YES).sum())
    groups = int(app_vulns[grouping.GROUP_KEY].nunique()) if not app_vulns.empty else 0
    families = int(app_mbss[grouping.FAMILY].nunique()) if not app_mbss.empty else 0
    theme.kpis([
        {"label": "Servers", "value": theme.number(len(servers)), "tone": "primary",
         "sub": f"{production:,} production · {len(servers) - production:,} development"},
        {"label": "Open vulnerabilities", "value": theme.number(len(app_vulns)),
         "sub": f"{groups:,} fix group{'' if groups == 1 else 's'}" if groups else "none open"},
        {"label": "Past SLA", "value": theme.number(breached), "tone": "alert" if breached else "",
         "sub": f"on {int(servers['Past SLA'].gt(0).sum()):,} server(s)"},
        {"label": "MBSS failed checks", "value": theme.number(len(app_mbss)),
         "sub": f"{families:,} control famil{'y' if families == 1 else 'ies'}" if families else "none failing"},
        {"label": "Servers with a CS gap", "value": theme.number(int(servers["CS gaps"].gt(0).sum())),
         "sub": f"{int(servers['CS gaps'].sum()):,} control(s) missing"},
        {"label": "Need a reboot", "value": theme.number(reboots),
         "sub": f"of {len(servers):,} server(s), to finish the fixes"},
    ])

    one, two, three = st.columns([1.3, 1.5, 3.2], vertical_alignment="center")
    pending = bool(len(app_vulns) or len(app_mbss) or int(servers["CS gaps"].sum()))
    if one.button("Plan the fixes", type="primary", icon=":material/event:", key="a_to_schedule", width="stretch",
                  disabled=not pending or not handoff.can_open("schedule"),
                  help="Opens the Fix Schedule page with this application and a schedule already built from the "
                       "work on its servers."):
        handoff.open_schedule(application, st.session_state.get("a_servers", "all"))
    if two.button("Email this analysis", icon=":material/mail:", key="a_to_email", width="stretch",
                  disabled=not handoff.can_open("email"),
                  help="Opens the Email report page with this application: its findings by kind, server by server, "
                       "and its schedule."):
        handoff.open_email(application)
    three.caption("The schedule is sized by the kinds of fix on each server. The email names each server of this "
                  "application; you choose the recipients and can switch that part off before sending.")

    tabs = st.tabs(["By server", "By issue group", "Recommended schedule"], key="a_tabs", on_change="rerun")
    if tabs[0].open:
        with tabs[0]:
            _tab_servers(application, app_vulns, app_mbss, app_cs, servers, hostnames)
    if tabs[1].open:
        with tabs[1]:
            _tab_groups(application, app_vulns, app_mbss, app_cs, servers, hostnames)
    if tabs[2].open:
        with tabs[2]:
            _tab_schedule(application, *whole, policies, calendar)
