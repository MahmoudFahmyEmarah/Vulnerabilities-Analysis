"""Reusable page pieces: the AI recommendation panel, table helpers, downloads."""
from __future__ import annotations

from typing import Any

import pandas as pd
import streamlit as st

import settings
from agents import base_agent
from agents.base_agent import AgentError
from guardrails.input_checks import strip_html
from memory.knowledge_base import KnowledgeBase
from tools import reboot, server_search
from ui import state, theme
from workflows import export, playbook, recommend

_RESTART = {"none": ("No restart", "gray"), "service": ("Service restart", "orange"), "host": ("Host reboot", "red")}


def server_filter(where: Any, frame: pd.DataFrame, hostnames: dict[str, str], key: str) -> pd.Series:
    """A "Server" search box in ``where``; returns which rows of ``frame`` match it (all when empty)."""
    query = where.text_input(
        "Server (IP or host name)", key=key, placeholder="e.g. 10.9.2.221 or 10.8.174. or kts",
        help="A complete address finds that server only. The start of an address (10.8.174.) finds every "
             "server in that range. Other text is looked for in the host name. Separate several with commas.")
    found = server_search.mask(frame, query, hostnames)
    if query and query.strip():
        servers = frame.loc[found, "Device Name"].nunique() if "Device Name" in frame else int(found.sum())
        where.caption(f"{servers:,} server(s) match." if servers else "No server matches.")
    return found


REBOOT_CHOICES = ["Needs a reboot", "No reboot"]
REBOOT_HELP = ("Whether the fix ends in a server reboot. Yes for kernel updates, core system packages (glibc, "
               "systemd ...), Windows updates, operating system upgrades and boot-time baseline settings, or when "
               "the report or a stored AI recommendation says so. Everything else needs at most a service restart.")


SERVER_REBOOT = "Server reboot"
SERVER_REBOOT_HELP = ("Whether the server needs a reboot for any of its open findings in the sidebar scope: a "
                      "vulnerability, a failed MBSS check, or an obsolete operating system in the CS Controls "
                      "report. It is the same on every row of a server. The Reboot column beside it is about "
                      "the row itself.")
REBOOT_COLUMNS = {"Reboot": st.column_config.TextColumn(help=REBOOT_HELP),
                  SERVER_REBOOT: st.column_config.TextColumn(help=SERVER_REBOOT_HELP)}


def reboot_filter(where: Any, frame: pd.DataFrame, key: str, column: str = reboot.REBOOT, label: str = "Reboot",
                  help: str = REBOOT_HELP) -> pd.Series:
    """A "Reboot" choice in ``where``; returns which rows of ``frame`` match it (all when nothing is picked)."""
    picked = where.pills(label, REBOOT_CHOICES, key=key, help=help)
    if not picked or column not in frame:
        return pd.Series(True, index=frame.index)
    return frame[column].eq(reboot.YES if picked == REBOOT_CHOICES[0] else reboot.NO)


def servers_to_reboot(data: Any) -> set[str]:
    """Servers in the sidebar scope that need a reboot for any open finding, whichever report it is in."""
    vulns, mbss, cs, _ = state.filtered(data)
    return reboot.servers_needing_reboot(vulns, mbss, cs)


def reboot_columns_after(frame: pd.DataFrame, after: str = "Environment") -> pd.DataFrame:
    """``frame`` with its reboot columns moved right after ``after``, so they show without scrolling sideways."""
    moved = [column for column in (reboot.REBOOT, SERVER_REBOOT, "Reboot because") if column in frame]
    rest = [column for column in frame.columns if column not in moved]
    position = rest.index(after) + 1 if after in rest else len(rest)
    return frame[rest[:position] + moved + rest[position:]]


def flag_server_reboot(frame: pd.DataFrame, needing: set[str], server: str = "Device Name") -> pd.DataFrame:
    """``frame`` with the Server reboot column (Yes / No), placed after Reboot when the frame has one."""
    if server not in frame:
        return frame
    flags = frame[server].isin(needing).map({True: reboot.YES, False: reboot.NO})
    out = frame.drop(columns=SERVER_REBOOT, errors="ignore")
    position = list(out.columns).index(reboot.REBOOT) + 1 if reboot.REBOOT in out else len(out.columns)
    out.insert(position, SERVER_REBOOT, flags)
    return out


def reboot_badge(needed: bool) -> tuple[str, str]:
    return ("Needs a reboot", "red") if needed else ("No reboot", "gray")


def with_server_reboot(table: pd.DataFrame, vulns: pd.DataFrame, mbss: pd.DataFrame,
                       server: str = "Device Name", cs: pd.DataFrame | None = None) -> pd.DataFrame:
    """A per-server table with Reboot (Yes / No) and Reboot because, from the rows given."""
    why = reboot.server_flags(vulns, mbss, cs=cs).set_index("Device Name")["Reboot because"].to_dict()
    return table.assign(**{"Reboot": table[server].map(lambda name: reboot.YES if name in why else reboot.NO),
                           "Reboot because": table[server].map(lambda name: why.get(name, ""))})


def selected_row(event: Any) -> int | None:
    """Index of the row picked in an st.dataframe(on_select='rerun') table, or None."""
    rows = event.selection.rows if event and getattr(event, "selection", None) else []
    return rows[0] if rows else None


def capped_table(frame: pd.DataFrame, key: str, download_name: str, **kwargs: Any) -> Any:
    """Show at most ui.max_table_rows rows and offer the complete table as CSV. Returns the table's event."""
    limit = int(settings.load_config()["ui"]["max_table_rows"])
    event = st.dataframe(frame.head(limit), hide_index=True, key=key, **kwargs)
    left, right = st.columns([3, 1])
    if len(frame) > limit:
        left.caption(f"Showing the first {limit:,} of {len(frame):,} rows. The download has all of them.")
    # The CSV is built only when the button is clicked, so large tables do not slow every rerun.
    right.download_button("Download CSV", lambda: frame.to_csv(index=False).encode("utf-8-sig"),
                          file_name=download_name, mime="text/csv", key=f"{key}-download", width="stretch")
    return event


LONG_TEXT = 200    # characters of a long cell shown in a table; the download keeps all of it


def _clipped(frame: pd.DataFrame) -> pd.DataFrame:
    """The rows as shown: long text (scan evidence, remediation) without HTML and cut to LONG_TEXT characters."""
    out = frame.copy()
    for column in out.columns:
        if not (pd.api.types.is_string_dtype(out[column]) or out[column].dtype == object):
            continue
        text = out[column].astype("string")
        if not text.str.len().gt(LONG_TEXT).any():
            continue
        text = text.map(strip_html, na_action="ignore").astype("string")
        long = text.str.len().gt(LONG_TEXT).fillna(False)
        out[column] = text.mask(long, text.str.slice(0, LONG_TEXT).str.rstrip() + "…")
    return out


def field_table(frame: pd.DataFrame, key: str, download_name: str, default: list[str], *,
                label: str = "Columns to show", **kwargs: Any) -> Any:
    """A table over every field of ``frame`` with a column picker: ``default`` columns first, the rest on request.

    Columns that hold nothing are not offered. Long text is cut in the table (LONG_TEXT) and complete in
    the download; names of people are shown but left out of the download, as in Export to Excel.
    Returns the table's event.
    """
    filled = [column for column in frame.columns if frame[column].notna().any()]
    first = [column for column in default if column in filled]
    options = first + [column for column in filled if column not in first]
    shown = st.multiselect(label, options, default=first, key=f"{key}-columns",
                           help="Every field of the report is listed here. Long text is shortened in the table; "
                                "the download has it in full.")
    if not shown:
        st.info("Pick at least one column to show.")
        return None
    limit = int(settings.load_config()["ui"]["max_table_rows"])
    event = st.dataframe(_clipped(frame[shown].head(limit)), hide_index=True, key=key, **kwargs)
    staff = [column for column in shown if column in export.STAFF_COLUMNS]
    download = frame[[column for column in shown if column not in staff]]
    left, right = st.columns([3, 1])
    notes = []
    if len(frame) > limit:
        notes.append(f"Showing the first {limit:,} of {len(frame):,} rows. The download has all of them.")
    if staff:
        notes.append(f"Names of people ({', '.join(staff)}) are left out of the download.")
    if notes:
        left.caption(" ".join(notes))
    right.download_button("Download CSV", lambda: download.to_csv(index=False).encode("utf-8-sig"),
                          file_name=download_name, mime="text/csv", key=f"{key}-download", width="stretch")
    return event


def render_recommendation(result: dict[str, Any], key: str, finding: dict[str, Any] | None = None,
                          servers: pd.DataFrame | None = None) -> None:
    content = result["content"]
    st.markdown(f"**{content.get('summary', '')}**")
    restart_text, restart_tone = _RESTART.get(content.get("restart_required", "none"), _RESTART["none"])
    chips = [(restart_text, restart_tone),
             ("Downtime expected" if content.get("downtime_expected") else "No downtime expected",
              "red" if content.get("downtime_expected") else "gray")]
    if content.get("estimated_minutes_per_server"):
        chips.append((f"~{content['estimated_minutes_per_server']} min per server", ""))
    source = "From the knowledge base" if result["source"] == "knowledge base" else "Generated now"
    chips.append((f"{source}{' · ' + result['model'] if result.get('model') else ''}", "solid"))
    theme.badges(chips)

    for warning in result.get("warnings", []):
        st.warning(warning, icon=":material/warning:")
    if content.get("root_cause"):
        st.markdown(f"**Why it is flagged.** {content['root_cause']}")
    if content.get("prerequisites"):
        st.markdown("**Before you start**\n" + "\n".join(f"- {item}" for item in content["prerequisites"]))

    st.markdown("**Steps**")
    for number, step in enumerate(content.get("steps", []), 1):
        st.markdown(f"{number}. **{step.get('title', '')}**" + (f"  \n   {step['detail']}" if step.get("detail") else ""))
        if step.get("commands"):
            st.code("\n".join(step["commands"]), language="bash")
    for heading, field in (("Verify", "verification"), ("Roll back", "rollback")):
        if content.get(field):
            st.markdown(f"**{heading}**")
            st.code("\n".join(content[field]), language="bash")
    if content.get("caveats"):
        st.markdown("**Confirm before running**\n" + "\n".join(f"- {item}" for item in content["caveats"]))

    st.caption("AI-generated guidance. Review it against the vendor advisory and test in development first.")
    _use_it(result, key, finding or {}, servers)
    stored = {"like": 1, "dislike": 0}.get(result.get("feedback") or "")
    vote = st.feedback("thumbs", key=f"fb-{key}-{result['id']}", default=stored)
    if vote is not None and vote != stored:
        KnowledgeBase().set_feedback(result["id"], "like" if vote == 1 else "dislike")
        result["feedback"] = "like" if vote == 1 else "dislike"
        st.toast("Thanks. A disliked answer is not reused; ask again to get a new one."
                 if vote == 0 else "Thanks. This answer will be reused for the same finding.")


def _use_it(result: dict[str, Any], key: str, finding: dict[str, Any], servers: pd.DataFrame | None) -> None:
    """Take the recommendation further: an Ansible playbook to review and run, or the Run on servers page."""
    content = result["content"]
    commands = [command for step in content.get("steps", []) for command in step.get("commands", [])]
    hosts = list(dict.fromkeys(servers["Device Name"])) if servers is not None and "Device Name" in servers else []
    title = str(finding.get("Title") or finding.get("Control Description") or finding.get("Control") or key)
    parallel = int(settings.load_policies()["scheduling"]["max_parallel_servers"])
    left, right, _ = st.columns([1.6, 1.4, 2])
    left.download_button(
        "Download Ansible playbook", lambda: playbook.finding_bundle(content, finding, servers, parallel=parallel,
                                                                     model=result.get("model", "")),
        file_name=f"ansible_{playbook.group_name(title)[:60]}.zip", mime="application/zip", key=f"pb-{key}-{result['id']}",
        icon=":material/download:", width="stretch",
        help=f"playbook.yml with these steps as tasks, and inventory.ini with the {len(hosts)} affected server(s). "
             "Risky commands and commands with a placeholder are left out as comments. It targets development "
             "unless you pass -e target=production.")
    if right.button("Run on servers…", key=f"run-{key}-{result['id']}", icon=":material/terminal:", width="stretch",
                    disabled=not commands or "remote" not in state.pages(),
                    help="Open the Run on servers page with these commands and the affected servers filled in."):
        for stale in ("r_command", "r_hosts", "r_apps", "r_confirm", "remote_results"):
            st.session_state.pop(stale, None)
        st.session_state["remote_prefill"] = {"title": title, "commands": commands, "servers": hosts}
        st.switch_page(state.pages()["remote"])


def recommendation_panel(check_type: str, row: dict[str, Any], key: str, servers: pd.DataFrame | None = None) -> None:
    """Button + answer for one finding. Answers are stored and reused across users.

    ``servers`` (rows with Device Name, Environment and OS columns) feed the Ansible export and Run on servers.
    """
    state_key = f"rec::{check_type}::{key}"
    result = st.session_state.get(state_key) or recommend.cached_recommendation(check_type, row)
    if result and result.get("feedback") == "dislike":
        result = None

    with st.container(border=True):
        theme.title("AI recommendation")
        configured = base_agent.is_configured()
        label = "Regenerate" if result else "Recommend a fix"
        clicked = st.button(label, type="secondary" if result else "primary", key=f"btn-{state_key}",
                            icon=":material/auto_awesome:", disabled=not configured)
        if not configured:
            st.info("No model endpoint is configured yet. Add it on the Settings page to get recommendations.")
        if clicked:
            try:
                with st.spinner("Asking the model…"):
                    result = recommend.get_recommendation(check_type, row, force=bool(result))
                st.session_state[state_key] = result
            except AgentError as error:
                st.error(str(error))
        if result:
            render_recommendation(result, key, row, servers)
        elif configured:
            st.caption("No stored answer for this finding yet.")
