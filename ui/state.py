"""Shared data for every page: load the reports once, enrich them, apply the sidebar filters."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

import settings
from memory.knowledge_base import KnowledgeBase
from tools import (app_inventory, classifier, data_loader as dl, environment as env, groups, history,
                   inventory as inv, reboot)
from ui import account


@dataclass
class Data:
    vulns: pd.DataFrame
    mbss: pd.DataFrame
    cs: pd.DataFrame
    devices: pd.DataFrame                     # one row per server: environment, source, platform
    files: dict[str, Path | None]
    errors: dict[str, str] = field(default_factory=dict)
    team_ips: frozenset[str] = frozenset()
    inventory: pd.DataFrame = field(default_factory=pd.DataFrame)   # AI Platforms Inventory (reference)
    inventory_ips: frozenset[str] = frozenset()
    # address -> the application the reports give it, before the applications' own inventories refile it
    report_labels: dict[str, str] = field(default_factory=dict)
    truth_applications: tuple[str, ...] = ()      # applications whose own inventory is the source of truth

    @property
    def ai_platforms(self) -> frozenset[str]:
        """Application names of the AI platforms (the inventory's platform names)."""
        if "AI Platform" not in self.inventory:
            return frozenset()
        return frozenset(self.inventory["AI Platform"].dropna())


def _signature(path: Path | None) -> tuple:
    if path is None or not path.exists():
        return ("missing",)
    stat = path.stat()
    return (str(path), stat.st_size, stat.st_mtime_ns)


@st.cache_resource(show_spinner=False, max_entries=6)
def _read(kind: str, signature: tuple) -> pd.DataFrame:
    return dl.LOADERS[kind](Path(signature[0]))


def _apply_inventory(frame: pd.DataFrame, inventory: pd.DataFrame) -> pd.DataFrame:
    """For servers in the AI Platforms Inventory, use its platform name as the application.

    The inventory is the reference, so its name replaces the report's. The report's own label is
    kept in "Report Application"; role and cluster come along as extra columns.
    """
    if frame.empty or inventory.empty:
        return frame
    by_ip = inventory.set_index("IP")
    platform = frame["Device Name"].map(by_ip["AI Platform"])
    out = frame.assign(**{
        "Report Application": frame["Applications"],
        "AI Platform": platform,
        "Server Role": frame["Device Name"].map(by_ip["Server Role"]),
        "Cluster": frame["Device Name"].map(by_ip["Cluster"]),
    })
    out["Applications"] = frame["Applications"].where(platform.isna(), platform)
    if "Host Name" in out.columns:
        out["Host Name"] = out["Host Name"].fillna(frame["Device Name"].map(by_ip["Hostname"]))
    return out


def _labels(frames) -> dict[str, str]:
    """address -> application, from the first frame that lists the server."""
    labels: dict[str, str] = {}
    for frame in frames:
        if frame is None or frame.empty or "Applications" not in frame:
            continue
        servers = frame.drop_duplicates("Device Name")
        for address, application in zip(servers["Device Name"], servers["Applications"]):
            if pd.notna(address) and pd.notna(application):
                labels.setdefault(address, application)
    return labels


def _truth(labels: dict[str, str], errors: dict[str, str] | None = None) -> app_inventory.Truth:
    """What the applications' own source-of-truth inventories change for these servers (tools/app_inventory)."""
    try:
        return app_inventory.truth(app_inventory.load(), labels)
    except Exception as error:  # noqa: BLE001 - a broken inventories file must not take the reports down
        if errors is not None:
            errors["application_inventories"] = (
                f"Could not read the application inventories ({app_inventory.inventory_file().name}): {error}. "
                "Servers are filed as the reports say until the file is fixed.")
        return app_inventory.Truth()


def _refiled(frame: pd.DataFrame) -> tuple[pd.DataFrame, app_inventory.Truth]:
    """One report of another week, filed by the source-of-truth inventories like the current reports."""
    truth = _truth(_labels([frame]))
    return app_inventory.relabel(frame, truth.moves), truth


@st.cache_resource(show_spinner=False, max_entries=2)
def _enrich(signatures: tuple, overrides_sig: tuple, server_sig: tuple, config_sig: tuple, labels_sig: str,
            inventory_sig: tuple = (), app_inventory_sig: tuple = ()) -> Data:
    """Load the three reports and add environment, SLA and topic columns. Cached until an input changes."""
    config, policies = settings.load_config(), settings.load_policies()
    files: dict[str, Path | None] = {}
    frames: dict[str, pd.DataFrame] = {}
    errors: dict[str, str] = {}
    for kind, signature in zip((dl.VULN, dl.MBSS, dl.CS), signatures):
        files[kind] = Path(signature[0]) if signature[0] != "missing" else None
        try:
            frames[kind] = _read(kind, signature) if files[kind] else pd.DataFrame()
        except dl.SchemaError as error:
            errors[kind], frames[kind] = str(error), pd.DataFrame()
        except Exception as error:  # noqa: BLE001 - show the problem instead of a stack trace
            errors[kind], frames[kind] = f"Could not read {files[kind].name}: {error}", pd.DataFrame()

    inventory_file = settings.inventory_file()
    if inventory_file is not None and not inventory_file.exists():
        errors["inventory"] = (f"The AI Platforms Inventory is missing ({inventory_file.name} in "
                               f"{inventory_file.parent.name}/), so AI platform names and the All AI platforms group "
                               "are not shown. An admin can upload it on the Settings page (Reference files).")
    try:
        inventory = inv.load_inventory(settings.inventory_file(), config["app"].get("ai_inventory_names"))
    except Exception as error:  # noqa: BLE001 - a broken inventory file must not take the reports down
        errors["inventory"] = f"Could not read the AI Platforms Inventory: {error}"
        inventory = pd.DataFrame(columns=inv.COLUMNS)
    frames = {kind: _apply_inventory(frame, inventory) for kind, frame in frames.items()}
    # An application's own inventory that is its source of truth decides which servers are the application's.
    report_labels = _labels(frames.values())
    truth = _truth(report_labels, errors)
    frames = {kind: app_inventory.relabel(frame, truth.moves) for kind, frame in frames.items()}

    server_list = _read_server_list(errors)
    device_columns = ["Device Name", "Applications", "Platform", "Report Application"]
    known = [f[[c for c in device_columns if c in f.columns]] for f in frames.values() if not f.empty]
    all_devices = (pd.concat(known).drop_duplicates("Device Name") if known
                   else pd.DataFrame(columns=device_columns[:3]))
    resolved = _resolve(all_devices, server_list, inventory, errors)
    if "overrides" not in errors:     # with a broken override file every server stays production
        resolved = app_inventory.with_environments(resolved, truth.environments)
    devices = all_devices.merge(resolved, on="Device Name", how="left")
    team_ips = frozenset(server_list["IP"]) if not server_list.empty else frozenset()

    def with_environment(frame: pd.DataFrame) -> pd.DataFrame:
        if frame.empty:
            return frame
        return frame.merge(resolved, on="Device Name", how="left")

    vulns = with_environment(frames[dl.VULN])
    if not vulns.empty:
        vulns = dl.add_sla(vulns, config["sla_days"], int(config["sla_due_soon_days"]))
        kb = KnowledgeBase()
        topics = classifier.classify_findings(vulns, kb.topic_labels(), kb.topic_label_sources(),
                                              (config.get("classification") or {}).get("custom_rules"))
        for column in topics.columns:   # Topic, Topic Rule, Topic Confidence, Topic Evidence
            vulns[column] = topics[column]
        os_names = {name: classifier.os_family(name) for name in vulns["Operating System"].dropna().unique()}
        vulns["OS Family"] = vulns["Operating System"].map(os_names).fillna("Other / unknown")
    # Does the fix need a reboot? (tools/reboot). Stored AI answers that say "host reboot" are one of the signals.
    said = KnowledgeBase().host_restart_keys()
    vulns = reboot.with_flags(vulns, "vulnerabilities", said.get("vulnerability", ()))
    mbss = reboot.with_flags(with_environment(frames[dl.MBSS]), "mbss",
                             {key.split(": ", 1)[-1] for key in said.get("mbss", ())})
    return Data(vulns, mbss, with_environment(frames[dl.CS]), devices, files, errors,
                team_ips, inventory, frozenset(inventory["IP"]), report_labels, tuple(truth.applications))


def _file_sig(path: Path) -> tuple:
    return (path.stat().st_mtime_ns,) if path.exists() else (0,)


def _labels_sig() -> str:
    """Fingerprint of the stored OS / application labels: changes when a label is added or changed, not only
    when their number does, so a relabelled title refreshes the cached data."""
    kb = KnowledgeBase()
    labels = (sorted(kb.topic_labels().items()), sorted(kb.topic_label_sources().items()),
              sorted((kind, sorted(keys)) for kind, keys in kb.host_restart_keys().items()))   # feeds the Reboot flag
    return hashlib.sha1(repr(labels).encode("utf-8")).hexdigest()


_NEXT_PICKS = "_next_file_picks"


def use_newest_files(kinds) -> None:
    """From the next run on, show the newest file of these kinds (after an upload or a changed report date).

    Deleting the selectbox's value would not do: the browser keeps showing the old pick and sends it back.
    """
    found = dl.discover_files(settings.data_dir())
    st.session_state[_NEXT_PICKS] = {kind: found[kind][0].name for kind in kinds if found[kind]}


def _arguments() -> tuple:
    """What the enriched data depends on: the chosen report files and everything that shapes them."""
    found = dl.discover_files(settings.data_dir())   # newest report date first
    chosen = []
    for kind in (dl.VULN, dl.MBSS, dl.CS):
        picked = st.session_state.get(f"file::{kind}")
        options = found[kind]
        path = next((p for p in options if p.name == picked), options[0] if options else None)
        chosen.append(_signature(path))
    return (tuple(chosen), _file_sig(settings.overrides_file()), _file_sig(settings.server_list_file()),
            _file_sig(settings.CONFIG_FILE) + _file_sig(settings.POLICIES_FILE), _labels_sig(),
            _file_sig(settings.inventory_file()) if settings.inventory_file() else (),
            _file_sig(app_inventory.inventory_file()))


def load() -> Data:
    """Return the enriched data, reading the Excel files only when something changed."""
    # A file pick the Settings page changed after its selectbox was drawn (see use_newest_files). Set here,
    # before any selectbox of this run exists, so the browser shows the new pick too.
    for kind, name in st.session_state.pop(_NEXT_PICKS, {}).items():
        st.session_state[f"file::{kind}"] = name
    with st.spinner("Reading the reports. The first read of a new file takes about half a minute."):
        arguments = _arguments()
        data = _enrich(*arguments)
    access = account.access()
    if access is None:
        return data
    return _limited(arguments, tuple(sorted(access["applications"])))


def everything() -> Data:
    """The data without the signed-in user's application limit.

    Only ui/app_scope uses it, to read the servers of an application's own inventory: a server the reports
    file under another application belongs to the application whose confirmed inventory lists it. Nothing
    else may show rows from here to a limited user.
    """
    return _enrich(*_arguments())


@st.cache_resource(show_spinner=False, max_entries=12)
def _limited(arguments: tuple, allowed: tuple[str, ...]) -> Data:
    """The data a user limited to ``allowed`` applications may see. Every page starts from this, so
    nothing outside the user's groups is loaded into a page at all (not only filtered out of a table)."""
    data = _enrich(*arguments)
    vulns, mbss, cs, devices = (groups.limit(frame, allowed) for frame in (data.vulns, data.mbss, data.cs, data.devices))
    servers = set(devices["Device Name"]) if not devices.empty else set()
    inventory = data.inventory[data.inventory["IP"].isin(servers)] if not data.inventory.empty else data.inventory
    return replace(data, vulns=vulns, mbss=mbss, cs=cs, devices=devices, team_ips=frozenset(data.team_ips & servers),
                   inventory=inventory, inventory_ips=frozenset(data.inventory_ips & servers),
                   report_labels={address: label for address, label in data.report_labels.items() if address in servers})


# ---------------------------------------------------------------------- weeks ----
@dataclass(frozen=True)
class Week:
    """One weekly set of reports (at most one file of each kind) and the date of its newest report."""
    start: pd.Timestamp
    files: dict[str, dl.FileInfo]
    repeat: int = 0   # >0 when an earlier set is dated the same day (the same report added twice)

    @property
    def label(self) -> str:
        return f"Reports of {self.start:%d %b %Y}" + (f" ({self.repeat + 1})" if self.repeat else "")


def weeks() -> list[Week]:
    """Every weekly set of readable report files, newest first (tools.history.group_reports).

    Files are dated by their data, and every file is kept: two weekly reports never collapse into one
    set, whatever weekday their scans ended on.
    """
    return week_sets(info for infos in dl.describe_files(settings.data_dir()).values() for info in infos
                     if info.error is None)


def week_sets(infos) -> list[Week]:
    """Group FileInfos into labelled weekly sets, newest first (also used to preview a change)."""
    out: list[Week] = []
    days: dict[pd.Timestamp, int] = {}
    for start, files in history.group_reports(infos):
        day = start.normalize()
        out.append(Week(start, files, days.get(day, 0)))
        days[day] = days.get(day, 0) + 1
    return out


def _context_sig() -> tuple:
    """Everything besides the report files that changes how a week is enriched."""
    return (_file_sig(settings.overrides_file()), _file_sig(settings.server_list_file()),
            _file_sig(settings.CONFIG_FILE) + _file_sig(settings.POLICIES_FILE),
            _file_sig(settings.inventory_file()) if settings.inventory_file() else (),
            _file_sig(app_inventory.inventory_file()))


def _read_server_list(errors: dict[str, str] | None = None) -> pd.DataFrame:
    """The team server list, or an empty one if it cannot be used (it only ranks above the Production default,
    so leaving it out never turns a server into development)."""
    try:
        return env.load_server_list(settings.server_list_file())
    except Exception as error:  # noqa: BLE001 - a broken reference file must not take every page down
        if errors is not None:
            errors["server_list"] = (f"Could not use the server list {settings.server_list_file().name}: {error}. "
                                     "Its environments are left out until it is fixed.")
        return pd.DataFrame(columns=env.SERVER_LIST_COLUMNS)


def _resolve(devices: pd.DataFrame, server_list: pd.DataFrame, inventory: pd.DataFrame,
             errors: dict[str, str] | None = None) -> pd.DataFrame:
    """Environment / Env Source per server. If the override file cannot be read, every server is treated as
    production: an override may be what marks a server as production, so ignoring the file is not safe."""
    default = settings.load_policies()["production"]["unknown_environment_is"]
    try:
        overrides = env.load_overrides(settings.overrides_file())
    except Exception as error:  # noqa: BLE001
        if errors is not None:
            errors["overrides"] = (f"Could not read {settings.overrides_file().name}: {error}. Every server is "
                                   "treated as production until the file is fixed.")
        resolved = devices[["Device Name"]].drop_duplicates("Device Name").copy()
        return resolved.assign(Environment=env.PROD, **{"Env Source": env.SRC_ASSUMED})
    return env.resolve_environments(devices, server_list, overrides, default, inventory)


@st.cache_resource(show_spinner=False, max_entries=2)
def _server_list(signature: tuple) -> pd.DataFrame:
    return _read_server_list()


def _with_environment(frame: pd.DataFrame, inventory: pd.DataFrame) -> pd.DataFrame:
    """Add Environment / Env Source with the same rules as the other pages, for any set of servers."""
    if frame.empty:
        return frame.assign(Environment=pd.Series(dtype="object"), **{"Env Source": pd.Series(dtype="object")})
    names = [c for c in ("Device Name", "Applications", "Report Application") if c in frame]
    resolved = _resolve(frame[names], _server_list(_file_sig(settings.server_list_file())),
                        inventory)
    return frame.merge(resolved, on="Device Name", how="left")


# Columns kept for the comparison tables (the reports' long text columns are not needed there).
_COMPARE_COLUMNS = {
    dl.VULN: ["Device Name", "Qualys ID", "Port Number", "Title", "Severity", "Qualys Status", "Applications",
              "Report Application", "Platform", "Operating System", "Ageing in Days", "SLA Status",
              "Date First Found", "Last Scan Date Time"],
    dl.MBSS: ["Device Name", "Qualys Control ID", "Control Description", "Criticality", "Applications",
              "Report Application", "Platform", "OS Family", "Evaluation Date"],
}


def _prepared(kind: str, path: Path, inventory: pd.DataFrame) -> pd.DataFrame:
    frame, _ = _refiled(_apply_inventory(dl.LOADERS[kind](path), inventory))
    if kind == dl.VULN:
        config = settings.load_config()
        frame = dl.add_sla(frame, config["sla_days"], int(config["sla_due_soon_days"]))
    columns = _COMPARE_COLUMNS.get(kind)
    return frame[[c for c in columns if c in frame.columns]] if columns else frame


def _week_servers(files: tuple[tuple[str, tuple], ...]) -> set[str]:
    """Every server in one week's reports. The CS report lists all of them; the other two add any it misses."""
    servers: set[str] = set()
    for kind, signature in files:
        servers |= set(dl.load_summary(kind, Path(signature[0]))["Device Name"].dropna())
    return servers


@st.cache_resource(show_spinner=False, max_entries=6)
def _changes(kind: str, current: tuple, previous: tuple, current_files: tuple, previous_files: tuple,
             context: tuple, _inventory: pd.DataFrame) -> pd.DataFrame:
    now, before = _prepared(kind, Path(current[0]), _inventory), _prepared(kind, Path(previous[0]), _inventory)
    if kind == dl.CS:
        result = history.cs_changes(now, before)
    else:
        compare = history.vulnerability_changes if kind == dl.VULN else history.mbss_changes
        result = compare(now, before, _week_servers(current_files), _week_servers(previous_files))
    changed = _with_environment(result.drop(columns=["Environment", "Env Source"], errors="ignore"), _inventory)
    return app_inventory.with_environments(changed, _truth(_labels([changed])).environments)


def _week_files(week: Week) -> tuple:
    return tuple((kind, _signature(info.path)) for kind, info in sorted(week.files.items()))


def changes(kind: str, current: Week, previous: Week, data: Data) -> pd.DataFrame | None:
    """Per-finding changes of one report kind between two weeks, for every server (filter with scoped()).

    None when either week has no file of that kind. See tools/history.py for the rules.
    """
    if kind not in current.files or kind not in previous.files:
        return None
    with st.spinner("Comparing the two weeks…"):
        return _changes(kind, _signature(current.files[kind].path), _signature(previous.files[kind].path),
                        _week_files(current), _week_files(previous), _context_sig(), data.inventory)


@st.cache_resource(show_spinner=False, max_entries=64)
def _summary(kind: str, signature: tuple, context: tuple, _inventory: pd.DataFrame) -> pd.DataFrame:
    frame, truth = _refiled(_apply_inventory(dl.load_summary(kind, Path(signature[0])), _inventory))
    return app_inventory.with_environments(_with_environment(frame, _inventory), truth.environments)


def trend(week_list: list[Week], data: Data, by: str | tuple[str, ...] = ()) -> pd.DataFrame:
    """Weekly totals in the sidebar scope (per ``by`` group): open findings, past SLA, severities, MBSS, CS."""
    context = _context_sig()
    with st.spinner("Adding up the weekly reports…"):
        parts = [(kind, week.start, _scope(_summary(kind, _signature(info.path), context, data.inventory)))
                 for week in week_list for kind, info in week.files.items()]
    return history.weekly_trend(parts, by)


# -------------------------------------------------------------------- filters ----
ALL = "All"
# An entry of the Applications filter that stands for every AI platform in the inventory.
AI_GROUP = "All AI platforms"
GROUP_PREFIX = "Group: "   # entries of the Applications filter that stand for a named application group
def set_pages(pages: dict[str, Any]) -> None:
    """The st.Page objects this user may open, by name; set by app.py on every run (for st.switch_page)."""
    st.session_state["_pages"] = pages


def pages() -> dict[str, Any]:
    return st.session_state.get("_pages", {})


def _share(data: Data) -> None:
    """What _scope needs from the data, kept where it can read it."""
    st.session_state["_team_ips"] = data.team_ips
    st.session_state["_inventory_ips"] = data.inventory_ips
    st.session_state["_ai_platforms"] = data.ai_platforms


def sidebar_filters(data: Data) -> None:
    """Global filters. They apply to every page and keep their value when you switch pages."""
    _share(data)
    with st.sidebar:
        st.markdown("#### Scope")
        platforms = sorted(data.devices["Platform"].dropna().unique())
        default_platform = settings.load_config()["app"].get("team", "")
        if "f_platform" not in st.session_state:
            st.session_state["f_platform"] = default_platform if default_platform in platforms else ALL
        st.selectbox("Platform", [ALL] + platforms, key="f_platform")
        st.segmented_control("Environment", [ALL, env.PROD, env.DEV], key="f_env", default=ALL)
        if data.team_ips:
            st.toggle("Only servers in my team's server list", key="f_team",
                      help=f"Limits every page to the {len(data.team_ips)} servers in {settings.server_list_file().name}.")
        if data.inventory_ips:
            st.toggle("Only AI platform servers (inventory)", key="f_inventory",
                      help=f"Limits every page to the {len(data.inventory_ips)} servers in the AI Platforms Inventory.")
        scoped = _scope(data.devices, applications=False)
        options = sorted(scoped["Applications"].dropna().unique(), key=str.casefold)
        ai_platforms = [app for app in options if app in data.ai_platforms]
        # Named groups this user may pick: all of them, or only their own when their account is limited.
        access = account.access()
        known = groups.load_groups()
        mine = known if access is None else {name: known[name] for name in access["groups"] if name in known}
        shown = {GROUP_PREFIX + name: set(apps) for name, apps in sorted(mine.items(), key=lambda item: item[0].casefold())
                 if set(apps) & set(options)}
        st.session_state["_app_groups"] = shown
        options = ([AI_GROUP] if ai_platforms else []) + list(shown) + options
        # Drop selections that left the scope (for example after switching platform).
        st.session_state["f_apps"] = [app for app in st.session_state.get("f_apps", []) if app in options]
        notes = []
        if ai_platforms:
            notes.append(f"*{AI_GROUP}* picks every platform in the AI Platforms Inventory: {', '.join(ai_platforms)}.")
        if shown:
            notes.append("*Group: …* picks every application of a named group (set up on the Users page).")
        st.multiselect("Applications", options, key="f_apps", placeholder="All applications",
                       help="  \n".join(notes) or None)
        st.caption(f"{scoped['Device Name'].nunique():,} servers in scope before the application filter.")
        if access is not None:
            st.caption(f"Your account is limited to: **{', '.join(access['groups'])}** "
                       f"({len(access['applications'])} application(s)).")


def _scope(frame: pd.DataFrame, applications: bool = True) -> pd.DataFrame:
    if frame.empty:
        return frame
    state = st.session_state
    mask = pd.Series(True, index=frame.index)
    access = account.access()
    if access is not None and "Applications" in frame:
        # The user's own limit. load() already cuts the data; this also covers frames built from other
        # weeks' files (Trends, week-over-week changes), which never pass through load().
        mask &= frame["Applications"].isin(access["applications"])
    if state.get("f_platform", ALL) != ALL:
        mask &= frame["Platform"] == state["f_platform"]
    if state.get("f_env") in (env.PROD, env.DEV):
        mask &= frame["Environment"] == state["f_env"]
    if state.get("f_team") and "Device Name" in frame:
        mask &= frame["Device Name"].isin(st.session_state["_team_ips"])
    if state.get("f_inventory") and "Device Name" in frame:
        mask &= frame["Device Name"].isin(st.session_state["_inventory_ips"])
    if applications and state.get("f_apps"):
        mask &= frame["Applications"].isin(_picked_apps())
    return frame[mask]


def _picked_apps() -> set[str]:
    """The applications picked in the sidebar, with the AI platforms group replaced by its platforms."""
    picked = set(st.session_state.get("f_apps", []))
    if AI_GROUP in picked:
        picked = (picked - {AI_GROUP}) | set(st.session_state.get("_ai_platforms", ()))
    for label, applications in st.session_state.get("_app_groups", {}).items():
        if label in picked:
            picked = (picked - {label}) | set(applications)
    return picked


def scoped(frame: pd.DataFrame) -> pd.DataFrame:
    """Apply the sidebar filters to any frame with Device Name, Applications, Platform and Environment."""
    return _scope(frame)


def filtered(data: Data) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """(vulnerabilities, mbss, cs controls, devices) after the sidebar filters."""
    _share(data)
    return _scope(data.vulns), _scope(data.mbss), _scope(data.cs), _scope(data.devices)


def scope_label() -> str:
    state = st.session_state
    parts = [state.get("f_platform", ALL) if state.get("f_platform", ALL) != ALL else "All platforms"]
    if state.get("f_env") in (env.PROD, env.DEV):
        parts.append(state["f_env"])
    if state.get("f_team"):
        parts.append("team servers")
    if state.get("f_inventory"):
        parts.append("AI inventory servers")
    if state.get("f_apps"):
        named = [app.removeprefix(GROUP_PREFIX) for app in state["f_apps"] if app.startswith(GROUP_PREFIX)]
        others = [app for app in state["f_apps"] if app != AI_GROUP and not app.startswith(GROUP_PREFIX)]
        picked = (["AI platforms"] if AI_GROUP in state["f_apps"] else []) + named
        if others:
            picked.append(others[0] if len(others) == 1 else f"{len(others)} applications")
        parts.append(" + ".join(picked))
    return " · ".join(parts)


def hostnames(data: Data) -> dict[str, str]:
    """Address -> host name, from the CS Controls report and the AI inventory, for the server search."""
    names: dict[str, str] = {}
    if not data.inventory.empty:
        known = data.inventory.dropna(subset=["Hostname"])
        names.update(zip(known["IP"], known["Hostname"].astype(str)))
    if not data.cs.empty and "Host Name" in data.cs:
        known = data.cs.dropna(subset=["Host Name"])
        names.update(zip(known["Device Name"], known["Host Name"].astype(str)))
    return names


def as_of(frame: pd.DataFrame, column: str) -> str:
    if frame.empty or column not in frame:
        return "no data"
    latest = pd.to_datetime(frame[column], errors="coerce").max()
    return "unknown" if pd.isna(latest) else f"{latest:%d %b %Y}"
