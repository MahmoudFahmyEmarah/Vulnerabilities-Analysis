"""Which servers make up an application: the report's label, the application's own inventory, or both.

The Application view, Fix Schedule and Email report pages work on one application. They ask ``scope``
for that application's rows, and the user picks where its servers come from with ``picker``:

* Report                 the servers the reports file under the application (as before);
* Application inventory  the servers of the stored inventory (tools/app_inventory), whatever
                         application the reports give them;
* Both                   either.

The choice is kept per application for the session, so the three pages agree. Rows that come from the
inventory are relabelled to the application (the reports' own label stays in "Report Application"),
and an environment the inventory gives wins over the resolved one.

When an admin has made the inventory the application's source of truth there is no choice: its servers
come from the inventory here, and every other page files servers by it too (ui/state, tools/app_inventory).

Access: the inventory can name servers the reports file under an application the signed-in user may not
see. Only rows that ``app_inventory.honoured`` lets through are read from the unlimited data.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import pandas as pd
import streamlit as st

from tools import app_inventory, environment as env
from ui import account, state

REPORT, INVENTORY, BOTH = "report", "inventory", "both"
LABELS = {REPORT: "Report", INVENTORY: "Application inventory", BOTH: "Both"}
LISTED_IN = "Listed in"
SRC_APP_INVENTORY = app_inventory.SOURCE
_CHOICES = "_app_sources"


@dataclass
class Scope:
    application: str
    source: str                               # REPORT, INVENTORY or BOTH (always REPORT without an inventory)
    vulns: pd.DataFrame
    mbss: pd.DataFrame
    cs: pd.DataFrame
    devices: pd.DataFrame
    listed: pd.DataFrame                      # the inventory rows that count for this user
    waiting: pd.DataFrame                     # rows waiting for an admin
    comparison: dict[str, list[str]] = field(default_factory=dict)   # both / inventory_only / report_only
    hostnames: dict[str, str] = field(default_factory=dict)          # host names the inventory adds
    truth: bool = False                       # the inventory is the application's source of truth

    @property
    def has_inventory(self) -> bool:
        return not self.listed.empty

    def listed_in(self, address: str) -> str:
        """Where a server of the application is listed, for the server table."""
        if address in self.comparison.get("both", ()):
            return "Report and inventory"
        if address in self.comparison.get("inventory_only", ()):
            return "Inventory only"
        return "Report only"


def _part(frame: pd.DataFrame, application: str) -> pd.DataFrame:
    return frame[frame["Applications"] == application] if not frame.empty else frame


def report_applications(data: state.Data) -> dict[str, str]:
    """Address -> the application the loaded reports give it (after the AI inventory's names, before an
    application's own source-of-truth inventory refiles it)."""
    if getattr(data, "report_labels", None):
        return dict(data.report_labels)
    devices = data.devices
    return dict(zip(devices["Device Name"], devices["Applications"])) if not devices.empty else {}


def applications_with_inventory(stored: pd.DataFrame | None = None) -> list[str]:
    """Applications that have a stored inventory and that the signed-in user may open."""
    stored = app_inventory.load() if stored is None else stored
    names = sorted(stored["Application"].unique(), key=str.casefold)
    access = account.access()
    return names if access is None else [name for name in names if name in access["applications"]]


def is_truth(application: str) -> bool:
    """Whether an admin made the application's own inventory its source of truth."""
    return app_inventory.is_truth(application)


def remembered(application: str) -> str:
    if is_truth(application):
        return INVENTORY
    return st.session_state.get(_CHOICES, {}).get(application, REPORT)


def remember(application: str, source: str) -> None:
    st.session_state.setdefault(_CHOICES, {})[application] = source


def picker(where: Any, application: str, available: bool, key: str) -> str:
    """The "Servers from" choice for one application. Without a stored inventory it is the report."""
    if not available:
        return REPORT
    if is_truth(application):
        where.caption("Servers from",
                      help="An admin made this application's own server list its source of truth, so every "
                           "page takes its servers from that list. It is changed on the Application view page.")
        where.markdown("**Application inventory** · source of truth")
        return INVENTORY
    widget = f"{key}::{application}"
    if st.session_state.get(widget) not in LABELS:      # first time on this page: what another page chose
        st.session_state[widget] = remembered(application)
    picked = where.segmented_control(
        "Servers from", list(LABELS), format_func=LABELS.get, key=widget,
        help="**Report**: the servers the reports file under this application.  \n"
             "**Application inventory**: the servers of the inventory uploaded for it on the Application view "
             "page, whatever application the reports give them.  \n**Both**: either.") or REPORT
    remember(application, picked)
    return picked


def _relabel(rows: pd.DataFrame, application: str, environments: dict[str, str]) -> pd.DataFrame:
    """Rows read by address: file them under the application and take the inventory's environment."""
    if rows.empty:
        return rows
    original = rows["Report Application"].where(rows["Report Application"].notna(), rows["Applications"]) \
        if "Report Application" in rows else rows["Applications"]
    rows = rows.assign(**{"Report Application": original, "Applications": application})
    if environments and "Environment" in rows:
        given = rows["Device Name"].map(environments)
        rows["Environment"] = given.where(given.notna(), rows["Environment"])
        if "Env Source" in rows:
            rows["Env Source"] = rows["Env Source"].where(given.isna(), SRC_APP_INVENTORY)
    return rows


def _in_environment(rows: pd.DataFrame) -> pd.DataFrame:
    """The sidebar's environment choice, for rows that did not pass through the sidebar scope."""
    wanted = st.session_state.get("f_env")
    if rows.empty or wanted not in (env.PROD, env.DEV) or "Environment" not in rows:
        return rows
    return rows[rows["Environment"] == wanted]


def listed_rows(application: str) -> tuple[pd.DataFrame, pd.DataFrame]:
    """(the inventory rows of an application that count for the signed-in user, the rows waiting for an admin)."""
    stored = app_inventory.servers_of(application, active_only=False)
    waiting = stored[stored["Status"] == app_inventory.WAITING]
    if stored.empty:
        return stored, waiting
    access = account.access()
    listed = app_inventory.honoured(stored, report_applications(state.everything()),
                                    None if access is None else access["applications"])
    return listed, waiting


def available(application: str) -> bool:
    """Whether the application has an inventory the signed-in user can take its servers from."""
    return not listed_rows(application)[0].empty


def scope(data: state.Data, application: str, source: str | None = None,
          filtered: tuple[pd.DataFrame, ...] | None = None) -> Scope:
    """The rows of one application for the chosen source of its servers (default: the remembered choice).

    ``filtered`` are the page's own (vulnerabilities, MBSS, CS, devices) frames when it has already scoped
    them; otherwise the sidebar scope is used.
    """
    vulns, mbss, cs, devices = filtered if filtered is not None else state.filtered(data)
    report = [_part(frame, application) for frame in (vulns, mbss, cs, devices)]
    listed, waiting = listed_rows(application)
    if listed.empty and waiting.empty:
        return Scope(application, REPORT, *report, listed=listed, waiting=waiting)

    full = state.everything()
    truth = is_truth(application)
    if truth:    # the pages already file servers by the list: compare with what the reports themselves say
        labelled = {address for address, label in report_applications(full).items() if label == application}
    else:
        labelled = set(report[3]["Device Name"]) if not report[3].empty else set()
    comparison = app_inventory.compare(listed["IP"], labelled)
    names = {address: name for address, name in zip(listed["IP"], listed["Host name"]) if str(name).strip()}
    source = INVENTORY if truth else (source or remembered(application))
    if listed.empty or source not in (INVENTORY, BOTH):
        return Scope(application, REPORT, *report, listed=listed, waiting=waiting, comparison=comparison,
                     hostnames=names, truth=truth)

    addresses = set(listed["IP"])
    environments = {address: name for address, name in zip(listed["IP"], listed["Environment"]) if name}

    def own(everything: pd.DataFrame, labelled_rows: pd.DataFrame) -> pd.DataFrame:
        rows = everything[everything["Device Name"].isin(addresses)] if not everything.empty else everything
        rows = _in_environment(_relabel(rows, application, environments))
        if source == BOTH and not labelled_rows.empty:
            rows = pd.concat([labelled_rows, rows[~rows.index.isin(labelled_rows.index)]]) if not rows.empty else labelled_rows
        return rows

    frames = [own(whole, part) for whole, part in zip((full.vulns, full.mbss, full.cs), report[:3])]
    # Devices: one row per server, including inventory servers the reports do not know at all.
    known = own(full.devices, report[3])
    known = known.drop_duplicates("Device Name") if not known.empty else known
    missing = sorted(addresses - set(known["Device Name"] if not known.empty else ()))
    extra = _in_environment(pd.DataFrame({
        "Device Name": missing, "Applications": application, "Platform": "",
        "Environment": [environments.get(address, env.PROD) for address in missing],
        "Env Source": [SRC_APP_INVENTORY if address in environments else env.SRC_ASSUMED for address in missing]}))
    devices_out = pd.concat([known, extra], ignore_index=True) if len(extra) else known
    return Scope(application, source, *frames, devices_out, listed=listed, waiting=waiting, comparison=comparison,
                 hostnames=names, truth=truth)
