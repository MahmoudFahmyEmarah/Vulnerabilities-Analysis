"""Explore data: filter any of the three reports by one or several values per column, then count or download.

The sidebar scope (and the applications the signed-in user may see) applies first; the filters on
this page narrow what is left. The filter rules themselves live in tools/explore.py.

The CS Controls report opens already filtered on what counts as a gap (tools/data_loader.CS_GAP_VALUES):
one filter per control column with its gap values picked, and "any filter" as the way they combine, so
the rows are the servers with at least one gap.
"""
from __future__ import annotations

from io import BytesIO

import pandas as pd
import streamlit as st

import settings
from tools import data_loader as dl
from tools import explore
from ui import charts, state, theme
from workflows import export

REPORTS = ["Vulnerabilities", "MBSS", "CS Controls"]
DEFAULT_COLUMNS = {
    "Vulnerabilities": ["Applications", "Device Name", "Environment", "Title", "Severity", "Topic", "SLA Status",
                        "Ageing in Days", "Operating System", "Qualys Status", "Date First Found"],
    "MBSS": ["Platform", "Applications", "Device Name", "Environment", "Criticality", "MBSS Score", "Reboot",
             "OS Family", "Control Description", "Qualys Control ID", "Policy ID", "Days Failing", "Evaluation Date",
             "VM Integration", "VM Authentication", "Tracking Method"],
    # Where the server is and its gaps, then what the report says for every control and its score.
    "CS Controls": ["Device Name", "Host Name", "Applications", "Platform", "Environment", "Gaps",
                    "Controls with a gap",
                    *(column for status, score in dl.CS_CONTROLS.values() for column in (status, score) if column),
                    *dl.CS_OTHER_FIELDS],
}
ROW_NAME = {"Vulnerabilities": "findings", "MBSS": "failed checks", "CS Controls": "servers"}
MATCH_LABELS = {explore.EVERY: "Every filter", explore.ANY: "Any filter"}
MAX_EXCEL_ROWS = 50_000   # larger downloads are offered as CSV only: building a big workbook takes minutes

_profiles: dict[tuple, dict[str, str]] = {}


def _kinds(report: str, source: pd.DataFrame) -> dict[str, str]:
    """Which filter suits each column. Worked out once per loaded report, not on every click."""
    key = (report, id(source), len(source), tuple(source.columns))
    if key not in _profiles:
        if len(_profiles) > 24:
            _profiles.clear()
        _profiles[key] = explore.profile(source)
    return _profiles[key]


def _key(report: str, column: str, part: str) -> str:
    return f"x::{report}::{column}::{part}"


def _rule(report: str, column: str, kind: str) -> explore.Rule:
    """The rule for one column as the widgets currently stand (read from session state)."""
    saved = st.session_state
    modes = explore.MODES[kind]
    mode = saved.get(_key(report, column, "mode"))
    mode = mode if mode in modes else modes[0]
    if mode in explore.PICK_MODES:
        return explore.Rule(column, mode, values=tuple(saved.get(_key(report, column, "values")) or ()))
    if mode in (explore.CONTAINS, explore.NOT_CONTAINS):
        return explore.Rule(column, mode, text=str(saved.get(_key(report, column, "text")) or ""))
    return explore.Rule(column, mode, low=saved.get(_key(report, column, "low")),
                        high=saved.get(_key(report, column, "high")),
                        include_blank=bool(saved.get(_key(report, column, "blank"))))


def _rule_row(report: str, frame: pd.DataFrame, column: str, kind: str, rules: list[explore.Rule],
              match: str = explore.EVERY) -> None:
    """One filter line: the column, its condition, and the values. The values offered are those still
    possible after the other columns' filters, as in a spreadsheet; when any one filter is enough, the
    other columns do not narrow them."""
    name, condition, body = st.columns([1.5, 1.2, 4.3], vertical_alignment="center")
    name.html(f'<div class="sp-title">{theme.esc(column)}</div>')
    modes = explore.MODES[kind]
    mode_key = _key(report, column, "mode")
    if st.session_state.get(mode_key) not in modes:
        st.session_state[mode_key] = modes[0]
    mode = condition.selectbox("Condition", modes, key=mode_key, label_visibility="collapsed")
    others = frame if match == explore.ANY else frame[explore.apply(frame, rules, skip=column)]

    if mode in explore.PICK_MODES:
        key = _key(report, column, "values")
        picked = list(st.session_state.get(key) or [])
        counts = explore.value_counts(others[column], keep=picked, inside=kind == explore.LIST)
        st.session_state[key] = [value for value in picked if value in counts]
        body.multiselect("Values", list(counts), key=key, label_visibility="collapsed",
                         format_func=lambda value: f"{value}  ·  {counts[value]:,}",
                         placeholder=f"Choose one or more of {len(counts):,} values (type to search)")
    elif mode in (explore.CONTAINS, explore.NOT_CONTAINS):
        body.text_input("Text", key=_key(report, column, "text"), label_visibility="collapsed",
                        placeholder="Text to look for. Separate several with commas: any one of them counts")
    else:
        lowest, highest = explore.bounds(others[column])
        low, high, blank = body.columns([1, 1, 1], vertical_alignment="center")
        if kind == explore.DATE:
            low.date_input("From", value=None, key=_key(report, column, "low"), label_visibility="collapsed",
                           min_value=lowest, max_value=highest, format="YYYY-MM-DD")
            high.date_input("To", value=None, key=_key(report, column, "high"), label_visibility="collapsed",
                            min_value=lowest, max_value=highest, format="YYYY-MM-DD")
            blank.caption(f"From / to. Data runs {lowest} to {highest}." if lowest else "No dates in scope.")
        else:
            low.number_input("At least", value=None, key=_key(report, column, "low"), label_visibility="collapsed",
                             placeholder=f"At least (lowest is {lowest:,})" if lowest is not None else "At least")
            high.number_input("At most", value=None, key=_key(report, column, "high"), label_visibility="collapsed",
                              placeholder=f"At most (highest is {highest:,})" if highest is not None else "At most")
            blank.checkbox("Also keep blanks", key=_key(report, column, "blank"))


def _clear(report: str) -> None:
    for key in [key for key in st.session_state if str(key).startswith(f"x::{report}::")]:
        del st.session_state[key]
    st.session_state[f"x_columns::{report}"] = []
    st.session_state[f"x_match::{report}"] = explore.EVERY


def gap_filters(frame: pd.DataFrame, kinds: dict[str, str]) -> dict[str, list[str]]:
    """The CS gap rules as Explore filters: {report column: the values in it that count as a gap}.

    The values are taken from the data as it is spelled there, so each one can be picked in the list. A
    control whose column the report lacks, or that has no gap value in scope, gets no filter.
    """
    found: dict[str, list[str]] = {}
    for control, (status_column, _) in dl.CS_CONTROLS.items():
        if status_column not in frame.columns or kinds.get(status_column) != explore.VALUES:
            continue
        values = [value for value in explore.value_counts(frame[status_column]) if dl.cs_is_gap(control, value)]
        if values:
            found[status_column] = values
    return found


def _set_gap_filters(report: str, frame: pd.DataFrame, kinds: dict[str, str]) -> None:
    """Put the gap filters in place (session state), replacing whatever filters the report had."""
    _clear(report)
    gaps = gap_filters(frame, kinds)
    for column, values in gaps.items():
        st.session_state[_key(report, column, "mode")] = explore.IS_ANY
        st.session_state[_key(report, column, "values")] = values
    st.session_state[f"x_columns::{report}"] = list(gaps)
    st.session_state[f"x_match::{report}"] = explore.ANY if gaps else explore.EVERY


def _filters(report: str, frame: pd.DataFrame,
             kinds: dict[str, str]) -> tuple[list[explore.Rule], list[str], str]:
    """The filter builder. Returns the rules, the columns they are on, and how they combine."""
    is_cs = report == "CS Controls"
    # No stored column choice means the report is being opened (first visit, or back from another report
    # or page): start on the gap filters. After that the user's own filters, or none, stay.
    if is_cs and f"x_columns::{report}" not in st.session_state:
        _set_gap_filters(report, frame, kinds)
    with st.container(border=True):
        theme.title("Filters", "Pick the columns to filter by, and whether a row must match every one of them or "
                               "any one. Within a column, any of the values you pick counts."
                    + (" This report opens on the values that count as a gap." if is_cs else ""))
        columns = [column for column in frame.columns if column in kinds]
        key = f"x_columns::{report}"
        st.session_state[key] = [column for column in st.session_state.get(key, []) if column in columns]
        match_key = f"x_match::{report}"
        if st.session_state.get(match_key) not in MATCH_LABELS:
            st.session_state[match_key] = explore.EVERY
        widths = [4.2, 1.6, 1, 1] if is_cs else [4.6, 1.6, 1]
        parts = st.columns(widths, vertical_alignment="bottom")
        picked = parts[0].multiselect("Columns to filter by", columns, key=key,
                                      placeholder="Choose one or more columns, for example Severity, Applications, Title")
        match = parts[1].segmented_control(
            "Rows must match", list(MATCH_LABELS), format_func=MATCH_LABELS.get, key=match_key,
            help="Every filter: a row passes only when all the filters below are met. Any filter: one is enough "
                 "(for example a gap in any control).") or explore.EVERY
        if is_cs:
            parts[2].button("Gap filters", key=f"x_gaps::{report}", on_click=_set_gap_filters,
                            args=(report, frame, kinds), width="stretch",
                            help="Back to the filters this report opens with: every value that counts as a gap.")
        parts[-1].button("Clear filters", key=f"x_clear::{report}", on_click=_clear, args=(report,), width="stretch",
                         disabled=not picked)
        rules = [_rule(report, column, kinds[column]) for column in picked]
        for column in picked:
            _rule_row(report, frame, column, kinds[column], rules, match)
    return rules, picked, match


def _excel(frame: pd.DataFrame) -> bytes:
    buffer = BytesIO()
    frame.to_excel(buffer, index=False, sheet_name="Filtered data")
    return buffer.getvalue()


def _tab_rows(report: str, result: pd.DataFrame, picked: list[str], kinds: dict[str, str]) -> None:
    columns = [column for column in result.columns if column in kinds]
    default = [column for column in DEFAULT_COLUMNS[report] if column in columns]
    shown = st.multiselect("Columns to show", columns, default=default, key=f"x_show::{report}",
                           help="The columns you filter by are always shown as well.")
    display = shown + [column for column in picked if column not in shown]
    if not display:
        st.info("Pick at least one column to show.")
        return
    limit = int(settings.load_config()["ui"]["max_table_rows"])
    st.dataframe(result[display].head(limit), hide_index=True, height=460)
    staff = [column for column in display if column in export.STAFF_COLUMNS]
    download = result[[column for column in display if column not in staff]]
    note, as_csv, as_excel = st.columns([3, 1, 1], vertical_alignment="center")
    parts = []
    if len(result) > limit:
        parts.append(f"Showing the first {limit:,} of {len(result):,} rows; the downloads have all of them.")
    if staff:
        parts.append(f"Names of people ({', '.join(staff)}) are left out of downloads, as in Export to Excel.")
    if len(result) > MAX_EXCEL_ROWS:
        parts.append(f"Excel is offered up to {MAX_EXCEL_ROWS:,} rows; use CSV for more.")
    note.caption(" ".join(parts))
    name = f"{report.lower().replace(' ', '_')}_filtered"
    # Built only when a button is clicked, so a large result does not slow every change of a filter.
    as_csv.download_button("Download CSV", lambda: download.to_csv(index=False).encode("utf-8-sig"),
                           file_name=f"{name}.csv", mime="text/csv", key=f"x_csv::{report}", width="stretch")
    as_excel.download_button("Download Excel", lambda: _excel(download), file_name=f"{name}.xlsx",
                             mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                             key=f"x_xlsx::{report}", width="stretch", disabled=len(result) > MAX_EXCEL_ROWS)


def _tab_counts(report: str, result: pd.DataFrame, picked: list[str], kinds: dict[str, str]) -> None:
    choices = [column for column in result.columns if kinds.get(column) == explore.VALUES]   # one value per cell
    preferred = next((column for column in ("Applications", "Severity", "Criticality") if column in choices), None)
    by = st.multiselect("Count by", choices, default=[preferred] if preferred else [], max_selections=2,
                        key=f"x_count::{report}", help="One column, or two for every combination of their values.")
    if not by:
        st.info("Pick a column to count the matching rows by.")
        return
    table = explore.count_by(result, by)
    if len(by) == 1:
        # A neutral column name for the chart: report headings can hold characters a chart field cannot.
        top = table.head(15).rename(columns={by[0]: "Value"})
        top["Value"] = top["Value"].map(lambda value: value if len(value) <= 60 else value[:60].rstrip() + "…")
        top = top.drop_duplicates("Value")
        with st.container(border=True):
            theme.title(f"Top {len(top)} by {by[0]}", f"Matching {ROW_NAME[report]}")
            charts.show(charts.ranked_bars(top, "Value", "Rows", f"Matching {ROW_NAME[report]}"))
    limit = int(settings.load_config()["ui"]["max_table_rows"])
    st.dataframe(table.head(limit), hide_index=True, height=380,
                 column_config={"Share of rows": st.column_config.ProgressColumn("Share of rows", format="percent",
                                                                                 min_value=0, max_value=1)})
    st.download_button("Download counts (CSV)", lambda: table.to_csv(index=False).encode("utf-8-sig"),
                       file_name=f"{report.lower().replace(' ', '_')}_counts.csv", mime="text/csv",
                       key=f"x_counts_csv::{report}")


def render() -> None:
    data = state.load()
    vulns, mbss, cs, _ = state.filtered(data)
    theme.hero(
        "Explore data · filter the reports",
        "Filter any report by any column",
        "Pick a report, then filter it by one or several values in as many columns as you like, the way a "
        "spreadsheet filter works but across the whole report at once. Count the result by any column, or "
        "download exactly the rows you filtered.",
        [("Scope:", state.scope_label())],
    )
    report = st.segmented_control("Report", REPORTS, default=REPORTS[0], key="x_report") or REPORTS[0]
    frame = {"Vulnerabilities": vulns, "MBSS": mbss, "CS Controls": cs}[report]
    source = {"Vulnerabilities": data.vulns, "MBSS": data.mbss, "CS Controls": data.cs}[report]
    if frame.empty:
        st.info(f"No {report} data in this scope. Check the sidebar filters, or add the report on the Settings page.")
        return
    kinds = _kinds(report, source)
    rules, picked, match = _filters(report, frame, kinds)

    result = frame[explore.apply(frame, rules, match=match)]
    active = [rule for rule in rules if rule.active()]
    one_is_enough = match == explore.ANY and len(active) > 1
    servers = result["Device Name"].nunique() if "Device Name" in result else 0
    theme.kpis([
        {"label": f"Matching {ROW_NAME[report]}", "value": theme.number(len(result)), "tone": "primary",
         "sub": f"{theme.percent(len(result), len(frame))} of {len(frame):,} in scope",
         "progress": len(result) / len(frame)},
        {"label": "Servers", "value": theme.number(servers), "sub": "with at least one matching row"},
        {"label": "Applications", "value": theme.number(result["Applications"].nunique() if "Applications" in result else 0),
         "sub": "in the matching rows"},
        {"label": "Filters in use", "value": str(len(active)),
         "sub": "none: every row in scope is shown" if not active
         else "any one of them is enough" if one_is_enough else "all of them must match"},
    ])
    if active:
        theme.points([("or " if one_is_enough and index else "") + rule.describe()
                      for index, rule in enumerate(active)])
    if result.empty:
        st.warning("No row matches these filters. Loosen one of them.")
        return

    # on_change="rerun" makes the tabs lazy: only the open tab's table is built.
    tabs = st.tabs(["Rows", "Count by"], key=f"x_tabs::{report}", on_change="rerun")
    for tab, body in zip(tabs, (_tab_rows, _tab_counts)):
        if tab.open:
            with tab:
                body(report, result, picked, kinds)
