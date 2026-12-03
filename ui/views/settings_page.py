"""Settings: model endpoints, report and reference files, environment mapping, classifier, policy, logs."""
from __future__ import annotations

import os
import re
import uuid
from dataclasses import replace
from datetime import date, datetime, time
from pathlib import Path

import pandas as pd
import streamlit as st

import settings
from agents import base_agent, gateway
from agents.base_agent import AgentError
from agents.classifier import TopicClassifierAgent
from memory.knowledge_base import KnowledgeBase
from observability import tracing
from tools import classifier, data_loader as dl, environment as env, inventory as inv
from tools.saudi_calendar import SaudiCalendar
from ui import account, state, theme


def _shown(path: Path) -> str:
    """A path as people see it: relative to the project when it is inside it."""
    try:
        return path.resolve().relative_to(settings.ROOT).as_posix()
    except ValueError:
        return str(path)


_NEW = "__new__"


def _endpoint_rows(endpoints: list[gateway.Endpoint]) -> pd.DataFrame:
    return pd.DataFrame([{
        "Order": number, "Name": e.name, "Style": "Command A" if e.style == gateway.COMMAND else "OpenAI",
        "URL called": e.chat_url(), "Model sent": e.model or "–", "On": e.enabled,
        "TLS check": "CA bundle" if e.ca_bundle else ("yes" if e.verify_tls else "off"),
        "Proxy": "system" if e.use_proxy else "none", "Max tokens": e.max_tokens or "default",
        "API key": "saved" if e.api_key else (
            f"{e.api_key_env} ({'found' if gateway.env_value(e.api_key_env) else 'MISSING'})" if e.api_key_env else "–"),
        "Managed": "here" if e.source == gateway.SETTINGS_SOURCE else "LLM_BASE_URL (environment)",
    } for number, e in enumerate(endpoints, 1)])


def _test_endpoints(endpoints: list[gateway.Endpoint]) -> None:
    by_id = {e.id: e for e in endpoints}
    left, right = st.columns([3, 1.3], vertical_alignment="bottom")
    picked = left.multiselect("Endpoints to test", list(by_id), format_func=lambda i: by_id[i].label,
                              default=[e.id for e in endpoints if e.enabled], key="ep_test_pick",
                              help=f"Sends only the text \"{gateway.PROBE}\" — no project data — and checks the answer.")
    if right.button("Test selected", icon=":material/network_check:", key="ep_test", disabled=not picked,
                    width="stretch"):
        with st.spinner(f"Testing {len(picked)} endpoint(s)…"):
            st.session_state["ep_tests"] = gateway.probe_all([by_id[i] for i in picked])
    results = st.session_state.get("ep_tests") or []
    if not results:
        return
    passed = sum(1 for health in results if health.ok)
    if passed == len(results):
        st.success(f"All {len(results)} tested endpoint(s) passed.", icon=":material/check_circle:")
    elif passed:
        st.warning(f"{passed} of {len(results)} tested endpoints passed. The AI features use the first one that "
                   "answers, in the order of the table.", icon=":material/rule:")
    else:
        st.error(f"None of the {len(results)} tested endpoint(s) passed, so the AI features cannot answer yet.",
                 icon=":material/error:")
    for health in results:
        _test_result(health)


def _plain(text: object) -> str:
    """Text from a server or a settings field, made safe to place inside a Markdown message."""
    return "".join("\\" + char if char in "\\`*_[]<>#|~" else char for char in " ".join(str(text).split()))


def _test_result(health: gateway.Health) -> None:
    """One endpoint's test: green when it passed, red with what happened and what to do when it failed."""
    name = _plain(health.endpoint)
    if health.ok:
        st.success(f"**{name}: passed** in {health.seconds} s. The model answered “{_plain(health.answer)}”.",
                   icon=":material/check_circle:")
        return
    st.error(f"**{name}: failed** after {health.seconds} s.  \n"
             f"**What happened:** {_plain(health.problem)}  \n"
             f"**What to do:** {_plain(health.fix)}", icon=":material/error:")
    detail = health.error + (f"\nThe model answered: {health.answer}" if health.answer else "")
    with st.expander(f"Technical detail for {health.endpoint}"):
        st.code(detail, language=None, wrap_lines=True)


def _edit_endpoint(saved: list[gateway.Endpoint]) -> None:
    by_id = {e.id: e for e in saved}
    if "ep_pick_next" in st.session_state:   # set by Save / Delete on the previous run, before the picker exists
        st.session_state["ep_pick"] = st.session_state.pop("ep_pick_next")
    if st.session_state.get("ep_pick") not in (_NEW, *by_id):
        st.session_state.pop("ep_pick", None)
    choice = st.selectbox("Add or edit an endpoint", [_NEW, *by_id], key="ep_pick",
                          format_func=lambda i: "New endpoint…" if i == _NEW else by_id[i].name)
    current = by_id.get(choice) or gateway.Endpoint(name="", url="", system_role=False)
    with st.form(f"ep_form_{choice}", border=False):
        one, two, three = st.columns([2, 4, 2])
        name = one.text_input("Name", value=current.name, placeholder="GPT-OSS 120B")
        url = two.text_input("URL", value=current.url, placeholder="https://host/v1/chat/completions",
                             help="OpenAI style: the base URL, …/v1 or the full …/v1/chat/completions. "
                                  "Command A style: …/command/chat.")
        style = three.selectbox("Style", list(gateway.STYLES), index=list(gateway.STYLES).index(current.style),
                                format_func=gateway.STYLES.get)
        four, five, key_var_column, six = st.columns([2, 2, 2, 1])
        model = four.text_input("Model name to send (optional)", value=current.model,
                                help="Blank: no model field is sent and the deployment picks the model. Set it when "
                                     "the server routes by model name, as LiteLLM does.")
        key = five.text_input("API key (optional)", type="password", value="",
                              placeholder="A key is saved; blank keeps it" if current.api_key else "None needed",
                              help="Sent as a Bearer token only when set. Stored in the endpoints file, never shown. "
                                   "Prefer the variable on the right, which keeps the key out of that file.")
        key_variable = key_var_column.text_input(
            "API key from variable (optional)", value=current.api_key_env, placeholder="LITELLM_API_KEY",
            help="The name of a variable in .env or in the environment (on CML: the application's environment "
                 "variables) that holds the key. Used when no key is saved here.")
        max_tokens = six.number_input("Max tokens", 0, 200_000, int(current.max_tokens), step=1000,
                                      help="The answer budget for this endpoint; 0 = llm.max_tokens in config.yaml. "
                                           "A cut-off answer is retried once with twice the budget.")
        seven, eight, nine, ten = st.columns(4)
        enabled = seven.toggle("On", value=current.enabled, help="Off: kept in the list but never called.")
        verify = eight.toggle("Check the TLS certificate", value=current.verify_tls,
                              help="Leave on and give a CA bundle below for internal certificates. Off is a "
                                   "temporary workaround only.")
        proxy = nine.toggle("Use the system proxy", value=current.use_proxy,
                            help="Off (the default for internal hosts): HTTP(S)_PROXY is ignored for this endpoint.")
        system_role = ten.toggle("Separate system message", value=current.system_role,
                                 help="Off: the instructions are put at the top of the user message, which every "
                                      "deployment accepts. On: sent as a system message.")
        eleven, twelve, thirteen = st.columns([4, 1, 2])
        ca_bundle = eleven.text_input("CA bundle file (optional)", value=current.ca_bundle,
                                      placeholder="/etc/pki/tls/certs/ca-bundle.crt")
        position = twelve.number_input("Position", 1, len(saved) + 1,
                                       (saved.index(current) + 1) if current in saved else len(saved) + 1,
                                       help="Endpoints are tried in this order.")
        forget = thirteen.checkbox("Remove the saved key", disabled=not current.api_key)
        submitted = st.form_submit_button("Save endpoint", type="primary", icon=":material/save:")
    if submitted:
        if not name.strip() or not url.strip().lower().startswith(("http://", "https://")):
            st.error("Give the endpoint a name and a URL starting with http:// or https://.")
            return
        if any(e.name.strip().lower() == name.strip().lower() and e.id != current.id for e in saved):
            st.error("Another endpoint already has this name.")
            return
        if ca_bundle.strip() and not Path(ca_bundle.strip()).is_file():
            st.error(f"The CA bundle file {ca_bundle.strip()} does not exist where the app runs.")
            return
        if key_variable.strip() and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key_variable.strip()):
            st.error("The key variable must be a variable name such as LITELLM_API_KEY, not the key itself.")
            return
        updated = gateway.Endpoint(
            name=name.strip(), url=url.strip(), style=style, model=model.strip(),
            api_key="" if forget else (key.strip() or current.api_key), api_key_env=key_variable.strip(),
            enabled=enabled, verify_tls=verify,
            ca_bundle=ca_bundle.strip(), use_proxy=proxy, system_role=system_role, max_tokens=int(max_tokens),
            id=current.id or uuid.uuid4().hex[:8])
        others = [e for e in saved if e.id != updated.id]
        others.insert(int(position) - 1, updated)
        gateway.save_endpoints(others)
        st.session_state["ep_pick_next"] = updated.id
        st.session_state["ep_saved"] = f"Saved {updated.name}. New requests use it at once."
        st.rerun()
    if choice != _NEW:
        left, right = st.columns([3, 1], vertical_alignment="center")
        sure = left.checkbox(f"Yes, delete {current.name}", key=f"ep_confirm_{choice}")
        if right.button("Delete endpoint", icon=":material/delete:", key=f"ep_delete_{choice}", disabled=not sure,
                        width="stretch"):
            gateway.save_endpoints([e for e in saved if e.id != current.id])
            st.session_state["ep_pick_next"] = _NEW
            st.session_state["ep_saved"] = f"Deleted {current.name}."
            st.rerun()


def _model_section() -> None:
    config = base_agent.llm_settings()
    with st.container(border=True):
        theme.title("Model endpoints",
                    "Tried in order: when one does not answer (time-out, connection error, 429 or 5xx) the next one "
                    "does. No API key is needed unless an endpoint asks for one. Saved in "
                    f"{_shown(gateway.endpoints_file())} "
                    "(not in git).")
        if message := st.session_state.pop("ep_saved", None):
            st.success(message)
        endpoints = gateway.all_endpoints()
        if endpoints:
            st.dataframe(_endpoint_rows(endpoints), hide_index=True,
                         column_config={"URL called": st.column_config.TextColumn(width="large")})
            if not gateway.saved_endpoints():
                st.info("Only the LLM_BASE_URL endpoint is set here. Endpoints added on this page are kept in "
                        f"{_shown(gateway.endpoints_file())} on this machine: they do not travel with the code, so "
                        "copy that file from where you set them up, or add them below.", icon=":material/info:")
            if any(e.source == gateway.ENV_SOURCE for e in endpoints):
                st.caption("LLM_BASE_URL is set outside this page, so it cannot be edited here. Its certificate check "
                           "follows LLM_CA_BUNDLE (a CA file) and LLM_VERIFY_TLS (false switches the check off).")
            _test_endpoints(endpoints)
        else:
            st.info("No endpoint yet. Add one below; the AI buttons stay off until one is saved.")
        _edit_endpoint(gateway.saved_endpoints())
        st.caption(f"For every endpoint: answer budget {config.max_tokens:,} tokens (llm.max_tokens), time-out "
                   f"{config.timeout} s, reasoning effort {config.reasoning_effort or 'the server default'} — in "
                   "config.yaml. LLM_BASE_URL, when set where the app runs, is tried after the endpoints listed here. "
                   "Only whitelisted finding fields are sent; names of people never are (guardrails/policies.yaml → "
                   "llm_input).")


def _reference_section(data: state.Data) -> None:
    """The two reference workbooks: whether they are there, what they hold, and an upload to replace them."""
    with st.container(border=True):
        theme.title("Reference files", "The AI Platforms Inventory names the AI platforms (and the All AI platforms "
                                       "group); the team server list gives environments.")
        if message := st.session_state.pop("ref_saved", None):
            st.success(message)
        left, right = st.columns(2)
        inventory_path = settings.inventory_file()
        with left:
            st.markdown("**AI Platforms Inventory**")
            if inventory_path is None:
                st.caption("Switched off: config.yaml has no app.ai_inventory.")
            elif not inventory_path.exists():
                st.warning(f"Not found: {_shown(inventory_path)}. Upload it below.",
                           icon=":material/warning:")
            elif "inventory" in data.errors:
                st.error(data.errors["inventory"])
            else:
                platforms = sorted(data.ai_platforms, key=str.casefold)
                st.caption(f"{inventory_path.name}: {len(data.inventory):,} servers on {len(platforms)} AI platforms "
                           f"({', '.join(platforms)}).")
            upload = st.file_uploader("Upload the inventory workbook (.xlsx)", type=["xlsx"], key="ref_inventory",
                                      disabled=inventory_path is None)
            if upload is not None and inventory_path is not None and st.button("Use this inventory", key="ref_inv_save"):
                _save_reference(upload, inventory_path, "inventory")
        with right:
            server_list = settings.server_list_file()
            st.markdown("**Team server list**")
            if not server_list.exists():
                st.warning(f"Not found: {_shown(server_list)}. Upload it below.",
                           icon=":material/warning:")
            elif "server_list" in data.errors:
                st.error(data.errors["server_list"])
            else:
                st.caption(f"{server_list.name}: {len(data.team_ips):,} servers.")
            upload = st.file_uploader("Upload the team server list (.xlsx)", type=["xlsx"], key="ref_servers")
            if upload is not None and st.button("Use this server list", key="ref_srv_save"):
                _save_reference(upload, server_list, "server list")


def _save_reference(upload, target: Path, kind: str) -> None:
    """Check an uploaded reference workbook by reading it, then put it in place."""
    temporary = target.with_name(f"~upload-{target.name}")
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary.write_bytes(upload.getvalue())
    try:
        if kind == "inventory":
            try:   # the inventory reader takes any sheet with IP addresses, so refuse the team server list itself
                env.load_server_list(temporary)
                raise ValueError("it reads as the team server list")
            except env.ReferenceFileError:
                pass
            found = inv.load_inventory(temporary, settings.load_config()["app"].get("ai_inventory_names"))
            rows = len(found)
            what = f"{rows:,} servers on {found['AI Platform'].nunique()} AI platforms: " + ", ".join(
                sorted(found["AI Platform"].dropna().unique(), key=str.casefold))
        else:
            rows = len(env.load_server_list(temporary))
            what = f"{rows:,} servers"
        if not rows:
            raise ValueError("no server rows were found in it")
    except Exception as error:  # noqa: BLE001 - say why, keep the current file
        temporary.unlink(missing_ok=True)
        st.error(f"Not used: this does not look like the {kind} ({error}). The current file is kept.")
        return
    os.replace(temporary, target)
    st.session_state["ref_saved"] = f"Saved the {kind} ({what}). Every page uses it now."
    st.rerun()


_DATE_SOURCE = {
    "Last Scan Date Time": "the latest Last Scan Date Time in the file",
    "Evaluation Date": "the latest Evaluation Date in the file",
    dl.FILE_DATE: "the date the workbook was saved (this report has no date column)",
    dl.USER_DATE: "a date set below",
}
_SOURCE_SHORT = {"Last Scan Date Time": "latest scan", "Evaluation Date": "latest evaluation",
                 dl.FILE_DATE: "workbook saved"}
_KINDS = (dl.VULN, dl.MBSS, dl.CS)
_UPLOADED = " (uploaded)"


def _files_section(data: state.Data) -> None:
    with st.container(border=True):
        theme.title("Report files", f"Read from {settings.data_dir()}. Each file is dated by the data inside it; the "
                                    "newest of each kind is used unless you pick another. The Trends page compares weeks.")
        if message := st.session_state.pop("set_files_saved", None):
            st.success(message)
        found = dl.describe_files(settings.data_dir())
        columns = st.columns(3)
        for column, kind in zip(columns, _KINDS):
            by_name = {info.path.name: info for info in found[kind]}
            if by_name:
                column.selectbox(dl.KIND_LABEL[kind], list(by_name), key=f"file::{kind}",
                                 format_func=lambda name, infos=by_name: f"{name} · {infos[name].report_date:%d %b %Y}")
                chosen = by_name.get(st.session_state.get(f"file::{kind}")) or found[kind][0]
                column.caption(f"Report date {chosen.report_date:%d %b %Y}, from {_DATE_SOURCE[chosen.date_source]}"
                               + (f" (the file itself gives {chosen.found_date:%d %b %Y})."
                                  if chosen.date_source == dl.USER_DATE else ".")
                               + (f" {chosen.rows:,} rows." if chosen.rows else "")
                               + (f" {len(by_name)} files of this kind." if len(by_name) > 1 else ""))
                for skipped in chosen.skipped_sheets:
                    column.warning(f"Skipped {skipped}", icon=":material/warning:")
            else:
                column.warning(f"{dl.KIND_LABEL[kind]}: no file found.")
            if kind in data.errors:
                column.error(data.errors[kind])
        _report_weeks(found)
        _upload_reports(found)


def _as_day(value, fallback: date) -> date:
    """A date from the editor (date, Timestamp or blank)."""
    try:
        stamp = pd.Timestamp(value)
    except (TypeError, ValueError):
        return fallback
    return fallback if pd.isna(stamp) else stamp.date()


def _moved(info: dl.FileInfo, day: date) -> dl.FileInfo:
    """``info`` as it will be with report date ``day``: its own date again when ``day`` is that date."""
    if day == info.found_date.date():
        return replace(info, report_date=info.found_date, date_source=info.found_source, found=None)
    if day == info.report_date.date():
        return info
    return replace(info, report_date=datetime.combine(day, time()), date_source=dl.USER_DATE,
                   found=(info.found_date, info.found_source))


def _date_table(infos: list[dl.FileInfo], notes: list[str] | None = None) -> pd.DataFrame:
    table = pd.DataFrame({
        "Report": [dl.KIND_LABEL.get(info.kind, "—") for info in infos],
        "File": [info.path.name for info in infos],
        "Date in the file": [f"{info.found_date:%d %b %Y} ({_SOURCE_SHORT.get(info.found_source, info.found_source)})"
                             for info in infos],
        "Report date": [info.report_date.date() for info in infos],
        "Rows": [info.rows for info in infos],
    })
    if notes is not None:
        table["Note"] = notes
    return table


_DATE_COLUMN = st.column_config.DateColumn(
    "Report date", format="DD MMM YYYY",
    help="The week this file counts for. Files dated within three days of each other form one week. "
         "Set it back to the date in the file to undo.")


def _weeks_table(infos: list[dl.FileInfo], uploaded: frozenset[str] = frozenset()) -> pd.DataFrame:
    """Which file lands in which weekly set: one row per week, one column per report."""
    rows = []
    for week in state.week_sets(info for info in infos if info.error is None):
        row = {"Week": week.label}
        for kind in _KINDS:
            info = week.files.get(kind)
            row[dl.KIND_LABEL[kind]] = "" if info is None else info.path.name + (
                _UPLOADED if info.path in uploaded else "")
        rows.append(row)
    return pd.DataFrame(rows, columns=["Week", *(dl.KIND_LABEL[kind] for kind in _KINDS)])


def _alone(infos: list[dl.FileInfo], paths: set) -> list[str]:
    """Names of the files in ``paths`` that would make up a week on their own while other weeks exist."""
    weeks = state.week_sets(info for info in infos if info.error is None)
    if len(weeks) < 2:
        return []
    return [week.files[kind].path.name for week in weeks for kind in week.files
            if len(week.files) == 1 and week.files[kind].path in paths]


def _report_weeks(found: dict[str, list[dl.FileInfo]]) -> None:
    infos = [info for kind in _KINDS for info in found[kind]]
    if not infos:
        return
    st.markdown("**Report weeks**")
    st.caption("Change *Report date* when a file lands in the wrong week, for example a CS Controls workbook that "
               "was saved some days after the scans. The weeks below update before you save.")
    round_ = st.session_state.setdefault("set_dates_round", 0)
    table = _date_table(infos)
    edited = st.data_editor(table, key=f"set_dates_{round_}", hide_index=True,
                            disabled=[column for column in table.columns if column != "Report date"],
                            column_config={"Report date": _DATE_COLUMN})
    days = [_as_day(value, info.report_date.date()) for value, info in zip(edited["Report date"], infos)]
    after = [_moved(info, day) for info, day in zip(infos, days)]
    changed = [(info, day) for info, day, moved in zip(infos, days, after) if moved.report_date != info.report_date]
    st.dataframe(_weeks_table(after), hide_index=True)
    for name in _alone(after, {info.path for info, _ in changed}):
        st.warning(f"{name} would be a week of its own. If it belongs with other reports, give it their date.",
                   icon=":material/warning:")
    if changed and st.button(f"Save {len(changed)} report date(s)", type="primary", key="set_dates_save"):
        for info, day in changed:
            dl.set_report_date(info.path, None if day == info.found_date.date() else day)
        state.use_newest_files({info.kind for info, _ in changed})
        st.session_state["set_dates_round"] = round_ + 1
        st.session_state["set_files_saved"] = f"Saved the report date of {len(changed)} file(s)."
        st.rerun()


def _check_upload(path: Path) -> tuple[dl.FileInfo | None, str]:
    """The upload's report type and dates, or why it cannot be used (then it is not saved)."""
    kind = dl.sniff_kind(path)
    if kind is None:
        return None, "Not one of the three reports: not saved."
    info = dl.file_info(kind, path)
    if info.error:
        return info, f"Cannot be read: {info.error} Not saved."
    return info, ""


def _upload_reports(found: dict[str, list[dl.FileInfo]]) -> None:
    round_ = st.session_state.setdefault("set_upload_round", 0)
    uploads = st.file_uploader("Add report files (.xlsx)", type=["xlsx"], accept_multiple_files=True,
                               key=f"set_upload_{round_}") or []
    staged: dict[str, tuple[Path, dl.FileInfo | None, str]] = st.session_state.setdefault("set_staged", {})
    for file_id in [file_id for file_id in staged if file_id not in {upload.file_id for upload in uploads}]:
        dl.discard_upload(staged.pop(file_id)[0])      # removed from the upload box
    if not uploads:
        return
    with st.spinner("Reading the uploaded files to find their report dates. A large report takes about half a minute."):
        for upload in uploads:
            if upload.file_id not in staged:
                path = dl.stage_upload(upload.name, upload.getbuffer())
                staged[upload.file_id] = (path, *_check_upload(path))
    entries = [staged[upload.file_id] for upload in uploads]
    existing = {info.path.name for kind in _KINDS for info in found[kind]}
    seen: set[str] = set()
    notes, usable = [], []
    for path, info, problem in entries:
        if not problem and path.name in seen:
            problem = "Another upload has the same name: not saved."
        seen.add(path.name)
        notes.append(problem or ("Replaces the file of the same name." if path.name in existing else ""))
        usable.append(not problem)
    infos = [info or dl.FileInfo(path, "", dl.file_date(path), dl.FILE_DATE) for path, info, _ in entries]

    st.markdown("**Check the uploaded files**")
    table = _date_table(infos, notes)
    edited = st.data_editor(table, key=f"set_upload_dates_{round_}", hide_index=True,
                            disabled=[column for column in table.columns if column != "Report date"],
                            column_config={"Report date": _DATE_COLUMN})
    days = [_as_day(value, info.report_date.date()) for value, info in zip(edited["Report date"], infos)]
    ready = [(info, day) for info, day, ok in zip(infos, days, usable) if ok]
    if not ready:
        st.warning("None of these files can be saved.")
        return
    replaced = {info.path.name for info, _ in ready}
    after = ([info for kind in _KINDS for info in found[kind] if info.path.name not in replaced]
             + [_moved(info, day) for info, day in ready])
    st.caption("Weeks after saving:")
    st.dataframe(_weeks_table(after, frozenset(info.path for info, _ in ready)), hide_index=True)
    for name in _alone(after, {info.path for info, _ in ready}):
        st.warning(f"{name} would be a week of its own. If it belongs with other reports, give it their date.",
                   icon=":material/warning:")
    if st.button(f"Save {len(ready)} file(s)", type="primary", key="set_upload_save"):
        saved, failed = [], []
        for info, day in ready:
            try:
                target = dl.adopt_upload(info.path, settings.data_dir())
                dl.set_report_date(target, None if day == info.found_date.date() else day)
                saved.append(target.name)
            except OSError as error:
                failed.append(f"{info.path.name} ({error})")
        for path, _, _ in staged.values():
            if path.exists():
                dl.discard_upload(path)
        staged.clear()
        if failed:
            st.error(f"Could not save {', '.join(failed)}. Close the file if it is open elsewhere and try again.")
            return
        state.use_newest_files({info.kind for info, _ in ready})
        st.session_state["set_upload_round"] = round_ + 1
        st.session_state["set_dates_round"] = st.session_state.get("set_dates_round", 0) + 1
        st.session_state["set_files_saved"] = f"Saved {', '.join(saved)}. Every page now uses them."
        st.rerun()


def _environment_section(data: state.Data) -> None:
    with st.container(border=True):
        theme.title("Environment mapping",
                    "Servers with no known environment are treated as production. Set the environment per application here.")
        platform = st.session_state.get("f_platform", state.ALL)
        devices = data.devices if platform == state.ALL else data.devices[data.devices["Platform"] == platform]
        st.caption(f"Showing {platform if platform != state.ALL else 'all platforms'} (sidebar Platform filter).")
        counts = devices.groupby("Env Source")["Device Name"].nunique()
        theme.badges([(f"{source}: {count:,} servers", "red" if source == env.SRC_ASSUMED else "gray")
                      for source, count in counts.items()])
        try:
            overrides = env.load_overrides(settings.overrides_file())
        except Exception as error:  # noqa: BLE001 - do not offer a save that would overwrite the file
            st.error(f"Could not read {settings.overrides_file().name}: {error}. Fix or remove the file to edit "
                     "the mapping here. Until then every server is treated as production.")
            return
        # The mapping applies to exactly the servers counted here: those with no confirmed environment, or
        # already set in the override file. Servers that the AI inventory, the application name or the
        # server list place keep their environment, so mapping an application never flips them.
        editable_sources = [env.SRC_ASSUMED, env.SRC_OVERRIDE]
        shown_apps = devices.loc[devices["Env Source"].isin(editable_sources), "Applications"].dropna().unique()
        everywhere = data.devices[data.devices["Applications"].isin(shown_apps)]   # all platforms of those apps
        editable = everywhere[everywhere["Env Source"].isin(editable_sources)]
        members = {app: sorted(group["Device Name"].dropna().unique())
                   for app, group in editable.groupby("Applications")}
        placed = everywhere[~everywhere["Env Source"].isin(editable_sources)].groupby("Applications")["Device Name"].nunique()
        table = pd.DataFrame({
            "Applications": list(members),
            "Platform": [", ".join(sorted(editable.loc[editable["Applications"] == app, "Platform"].dropna().unique()))
                         for app in members],
            "Servers": [len(servers) for servers in members.values()],
            "Already placed (not changed)": [int(placed.get(app, 0)) for app in members],
            "Environment": [env.mapped_environment(overrides, app, servers) for app, servers in members.items()],
        }).sort_values("Servers", ascending=False, ignore_index=True)
        edited = st.data_editor(
            table, hide_index=True, key="set_env_editor", height=340,
            disabled=["Applications", "Platform", "Servers", "Already placed (not changed)"],
            column_config={
                "Servers": st.column_config.NumberColumn(
                    "Servers", help="Servers this mapping applies to: no confirmed environment, or set here before."),
                "Already placed (not changed)": st.column_config.NumberColumn(
                    help="Servers of this application whose environment comes from the AI inventory, the "
                         "application name or the server list. Saving a mapping does not change them."),
                "Environment": st.column_config.SelectboxColumn(
                    "Environment", options=[env.PROD, env.DEV],
                    help="Leave blank to keep the safe default (production)."),
            })
        if st.button("Save environment mapping", type="primary", key="set_env_save"):
            before = dict(zip(table["Applications"], table["Environment"]))
            chosen = {app: (value if isinstance(value, str) and value else None)
                      for app, value in zip(edited["Applications"], edited["Environment"])
                      if (value if isinstance(value, str) and value else None) != before.get(app)}
            if not chosen:
                st.info("Nothing changed.")
            else:
                env.save_overrides(settings.overrides_file(), env.remap_applications(overrides, members, chosen))
                servers = sum(len(members[app]) for app in chosen)
                st.success(f"Saved {len(chosen)} application mapping(s) for {servers} server(s) to "
                           f"{settings.overrides_file().name}.")
                st.rerun()
        st.caption("For single servers, add rows with a Device Name to reference/environment_overrides.csv. "
                   "Servers in the AI Platforms Inventory take their environment from it "
                   f"({settings.load_config()['app'].get('ai_inventory', 'not configured')}).")


_KEEP, _REMOVE = "", "Remove the label"


def _title_table(vulns: pd.DataFrame, titles: pd.Series) -> pd.DataFrame:
    """One row per title in ``titles``: how many findings and servers, who fixes it now and why."""
    rows = vulns[titles]
    table = rows.groupby("Title", sort=False).agg(
        Findings=("Title", "size"), Servers=("Device Name", "nunique"), Owner=("Topic", "first"),
        **{"Decided by": ("Topic Rule", "first"), "Confidence": ("Topic Confidence", "first"),
           "Scan result says": ("Topic Evidence", "first")}).reset_index()
    table["Set owner"] = _KEEP
    return table.sort_values("Findings", ascending=False)


def _label_editor(table: pd.DataFrame, key: str, removable: bool) -> dict[str, str]:
    """Editable "Set owner" column. Returns {title: chosen value} for the rows that were changed."""
    options = [_KEEP, classifier.OS, classifier.APP] + ([_REMOVE] if removable else [])
    edited = st.data_editor(
        table, hide_index=True, key=key, height=min(420, 38 + 35 * len(table)),
        disabled=[c for c in table.columns if c != "Set owner"],
        column_order=["Title", "Set owner"] + [c for c in table.columns if c not in ("Title", "Set owner")],
        column_config={"Title": st.column_config.TextColumn(width="large"),
                       "Set owner": st.column_config.SelectboxColumn("Set owner", options=options, required=True,
                                                                     help="Choose who fixes this title, then save.")})
    chosen = edited[edited["Set owner"].astype(str) != _KEEP]
    return dict(zip(chosen["Title"], chosen["Set owner"]))


def _save_labels(chosen: dict[str, str]) -> None:
    kb = KnowledgeBase()
    remove = [title for title, value in chosen.items() if value == _REMOVE]
    keep = {title: value for title, value in chosen.items() if value in (classifier.OS, classifier.APP)}
    if keep:
        kb.save_topic_labels(keep, classifier.MANUAL_SOURCE)
    if remove:
        kb.delete_topic_labels(remove)
    st.success(f"Saved {len(keep)} label(s)" + (f" and removed {len(remove)}" if remove else "") + ".")
    st.rerun()


def _classifier_section(data: state.Data) -> None:
    with st.container(border=True):
        theme.title("OS / application classification",
                    "Who fixes each finding: the operating system team or the application team.")
        if data.vulns.empty:
            st.caption("Load a vulnerability report first.")
            return
        vulns = data.vulns
        titled = vulns["Title"].notna() & (vulns["Title"].astype("string").str.strip() != "")
        untitled = int((~titled).sum())
        vulns = vulns[titled]
        by_level = vulns.groupby("Topic Confidence").agg(findings=("Title", "size"), titles=("Title", "nunique"))

        def level(name: str) -> tuple[int, int]:
            return (int(by_level.loc[name, "findings"]), int(by_level.loc[name, "titles"])) if name in by_level.index else (0, 0)

        high, medium, low = level(classifier.HIGH), level(classifier.MEDIUM), level(classifier.LOW)
        theme.kpis([
            {"label": "High confidence", "value": theme.percent(high[0], len(vulns)), "tone": "primary",
             "sub": f"{high[0]:,} findings · {high[1]:,} titles", "progress": high[0] / len(vulns)},
            {"label": "Medium confidence", "value": theme.number(medium[0]),
             "sub": f"{medium[1]:,} titles: a rule matched, nothing in the scan result confirms it"},
            {"label": "To review", "value": theme.number(low[0]), "tone": "alert" if low[0] else "",
             "sub": f"{low[1]:,} titles: no rule matched, or the scan result disagrees with the rule"},
            {"label": "Labelled by a person or the model", "value": theme.number(len(KnowledgeBase().topic_labels())),
             "sub": "titles with a stored label"},
        ])
        st.caption("A label you set here wins. Otherwise the title rules decide and the scan result checks them: a "
                   "table of OS packages or a Windows update points to the OS team, a file under an application "
                   "folder to the application team.")
        if untitled:
            st.caption(f"{untitled:,} finding(s) have no title in the report. They count as application issues and "
                       "cannot be labelled.")

        review = _title_table(vulns, vulns["Topic Confidence"] == classifier.LOW)
        if review.empty:
            st.success("Nothing to review: every title is placed by a rule, by the scan result or by a label.")
        else:
            st.markdown(f"**To review ({len(review)} titles).** Set the owner yourself, or ask the model for a "
                        "second opinion. A model label counts as Medium confidence; yours counts as High.")
            chosen = _label_editor(review, "set_review_editor", removable=False)
            save, ask, _ = st.columns([1.2, 1.8, 3])
            if save.button("Save my labels", type="primary", key="set_review_save", disabled=not chosen,
                           width="stretch"):
                _save_labels(chosen)
            if ask.button(f"Ask the model about these {len(review)}", key="set_classify", width="stretch",
                          disabled=not base_agent.is_configured(), icon=":material/auto_awesome:"):
                titles = [str(title) for title in review["Title"]]
                hints = {str(row["Title"]): f"{row['Scan result says']}; the rule '{row['Decided by']}' says {row['Owner']}"
                         if row["Scan result says"] else "" for _, row in review.iterrows()}
                try:
                    with st.spinner(f"Asking the model about {len(titles)} titles…"):
                        labels, details = TopicClassifierAgent().classify(titles, hints)
                    KnowledgeBase().save_topic_labels(labels, f"model:{details.get('model', '')}")
                    st.success(f"The model labelled {len(labels)} titles. Check them under 'Stored labels' below.")
                    st.rerun()
                except AgentError as error:
                    st.error(str(error))
            if not base_agent.is_configured():
                st.caption("No model endpoint is configured, so only manual labels are available.")

        labelled = _title_table(vulns, vulns["Topic Rule"] == classifier.LABEL_RULE)
        with st.expander(f"Stored labels in this report ({len(labelled)})"):
            if labelled.empty:
                st.caption("No title in this report has a stored label.")
            else:
                sources = KnowledgeBase().topic_label_sources()
                labelled.insert(5, "Set by", labelled["Title"].map(
                    lambda title: "A person" if str(sources.get(title, "")).startswith(classifier.MANUAL_SOURCE)
                    else str(sources.get(title, "")).replace("model:", "Model ")))
                changed = _label_editor(labelled, "set_labels_editor", removable=True)
                if st.button("Save changes", key="set_labels_save", disabled=not changed):
                    _save_labels(changed)
        st.caption("For titles that come back every month (Microsoft Office updates, for example) add a rule under "
                   "classification.custom_rules in config.yaml instead of labelling each one. Built-in rules: "
                   "tools/classifier.py, checked by evals/golden_set.jsonl.")


def _policy_section() -> None:
    policies = settings.load_policies()
    calendar = SaudiCalendar(policies)
    with st.container(border=True):
        theme.title("Change-window policy", "Edit guardrails/policies.yaml to change it. The schedule guardrail enforces it.")
        hours, production = policies["calendar"]["working_hours"], policies["production"]
        theme.facts([
            ("Time zone", policies["calendar"]["timezone"]),
            ("Working days", ", ".join(policies["calendar"]["working_days"])),
            ("Working hours", f"{hours['start']}–{hours['end']}"),
            ("Production windows", f"every night {production['night_window']['start']}–{production['night_window']['end']}; "
                                   f"weekend days {production['weekend_day_window']['start']}–{production['weekend_day_window']['end']}"),
            ("Holiday freeze", "on" if calendar.freeze else "off"),
            ("Development", "any time"),
            ("Next freeze days", ", ".join(f"{day:%d %b %Y} ({name})" for day, name in
                                           calendar.upcoming_holidays(calendar.now().date(), 200)[:6]) or "none in 200 days"),
        ])


def _logs_section() -> None:
    with st.expander("Knowledge base (stored recommendations)"):
        records = KnowledgeBase().recommendations()
        st.dataframe(records, hide_index=True) if not records.empty else st.caption("Nothing stored yet.")
    with st.expander("Model call log (observability/logs/llm_calls.jsonl)"):
        calls = tracing.recent()
        st.dataframe(calls, hide_index=True) if not calls.empty else st.caption("No model calls yet.")


def render() -> None:
    if not account.is_admin():   # app.py only offers this page to admins; this guards it anyway
        st.error("Only admins can open the Settings page.")
        return
    data = state.load()
    theme.hero("Settings", "Configuration",
               "Connect the self-hosted model, choose the report files, confirm which servers are production, and "
               "review the change-window policy.", [])
    _model_section()
    _files_section(data)
    _reference_section(data)
    _environment_section(data)
    _classifier_section(data)
    _policy_section()
    _logs_section()
