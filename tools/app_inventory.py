"""Server inventories of applications, uploaded by the people who run them.

The reports label every server with an application, and that label is sometimes wrong: a server sits
under another application, is missing, or has left the application. An application's own server list
is the correction. It is uploaded on the Application view page (an Excel or CSV sheet, or pasted
addresses), stored here, and from then on the pages can take the application's servers from the
report, from this inventory, or from both.

One CSV file holds every application's list (config.yaml -> app.application_inventories, by default
reference/application_inventories.csv; git-ignored, it holds server addresses). It opens in Excel:

    Application, IP, Host name, Environment, Role, Status, Uploaded by, Uploaded at, Confirmed by,
    Source of truth

Status is "Active" or "Waiting for an admin". A row waits when a user whose account is limited to
some applications lists a server the reports give to an application outside that limit: listing it
would show that user another application's findings, so an admin confirms it first. "Confirmed by"
names the admin (or the unlimited user who uploaded the row). For a limited user a row without a
confirmation only counts while the reports do not give its server to an application outside the
user's limit (``honoured``), so a later report cannot widen what the user sees either.

Source of truth. By default an inventory is a choice on the pages that work on one application. An
admin can make it the application's source of truth ("Source of truth" = Yes on its rows). Then every
page files servers by it (``truth``):

* a server of the list counts as the application, whatever application the reports give it. Moving a
  server away from another application needs a confirmed row, so it cannot widen what anybody sees;
* a server the reports file under the application that the list leaves out is filed under
  "<application> (not in its inventory)": it stays visible, it just no longer counts as the application;
* an environment the list gives wins for the application's servers.

Plain pandas, no Streamlit.
"""
from __future__ import annotations

import io
import ipaddress
import os
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

import pandas as pd

import settings
from tools.environment import DEV, PROD

ACTIVE, WAITING = "Active", "Waiting for an admin"
TRUTH, YES = "Source of truth", "Yes"
COLUMNS = ["Application", "IP", "Host name", "Environment", "Role", "Status", "Uploaded by", "Uploaded at",
           "Confirmed by", TRUTH]
SOURCE = "Application inventory"          # "Env Source" of an environment taken from an inventory
UPLOAD_COLUMNS = ["IP", "Host name", "Environment", "Role"]
MAX_SERVERS = 5000

_LOCK = threading.Lock()
_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IP_CELL = r"\s*(?:\d{1,3}\.){3}\d{1,3}\s*"
# Column headers an uploaded sheet may use, lower case, without spaces, dashes or underscores.
_ALIASES = {
    "IP": ("ip", "ipaddress", "ipaddr", "address", "devicename", "device", "serverip", "hostip", "ipv4", "privateip"),
    "Host name": ("hostname", "host", "servername", "server", "name", "fqdn", "dnsname", "computername", "node"),
    "Environment": ("environment", "enviroment", "env", "stage", "tier", "landscape"),
    "Role": ("role", "serverrole", "function", "purpose", "component", "service", "type", "description"),
}


class InventoryError(ValueError):
    """A message the page can show as it is."""


def inventory_file() -> Path:
    relative = settings.load_config()["app"].get("application_inventories") or "reference/application_inventories.csv"
    return settings.resolve(str(relative))


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _valid_ip(text: str) -> str | None:
    try:
        return str(ipaddress.IPv4Address(str(text).strip()))
    except ValueError:
        return None


def invalid_addresses(addresses: Iterable[Any]) -> list[str]:
    """The entries that are not an IPv4 address (empty ones are not counted)."""
    return [str(address) for address in addresses if str(address).strip() and _valid_ip(address) is None]


def environment_name(value: Any) -> str:
    """'Production', 'Development' or '' from whatever the sheet calls the environment."""
    text = str(value or "").strip().casefold()
    if not text or text in ("nan", "none", "-"):
        return ""
    if text.startswith(("prod", "prd", "live")) or text == "p":
        return PROD
    if text.startswith(("dev", "test", "tst", "uat", "sit", "qa", "stag", "stg", "non", "pre", "sandbox", "lab")):
        return DEV
    return ""


# ---------------------------------------------------------------------- reading an upload ----
def _key(header: Any) -> str:
    return re.sub(r"[\s_\-./]+", "", str(header).strip().casefold())


def _read_sheet(content: bytes, filename: str) -> pd.DataFrame:
    name = filename.casefold()
    try:
        if name.endswith((".xlsx", ".xlsm", ".xls")):
            sheets = pd.read_excel(io.BytesIO(content), sheet_name=None, dtype=str, engine="calamine")
            filled = [frame for frame in sheets.values() if not frame.dropna(how="all").empty]
            if not filled:
                raise InventoryError("The workbook has no filled sheet.")
            # the sheet with most addresses is the server list
            return max(filled, key=lambda frame: int(frame.astype(str).apply(lambda column: column.str.contains(_IP)).to_numpy().sum()))
        text = content.decode("utf-8-sig", errors="replace")
        return pd.read_csv(io.StringIO(text), dtype=str, sep=None, engine="python")
    except InventoryError:
        raise
    except Exception as error:  # noqa: BLE001 - whatever the parser says, the page shows one clear line
        raise InventoryError(f"Could not read {filename}: {error}") from None


def parse_table(frame: pd.DataFrame) -> tuple[pd.DataFrame, list[str]]:
    """(servers, notes) from a sheet: the IP column is found by its header or by its content."""
    frame = frame.dropna(how="all").dropna(axis=1, how="all")
    if frame.empty:
        raise InventoryError("The sheet is empty.")
    headers = {_key(column): column for column in frame.columns}
    found: dict[str, Any] = {}
    for target, names in _ALIASES.items():
        match = next((headers[name] for name in names if name in headers), None)
        if match is not None and match not in found.values():
            found[target] = match
    text = frame.astype("string")
    # the share of a column's cells that are an address and nothing else
    shares = {column: float(text[column].str.fullmatch(_IP_CELL).fillna(False).astype(bool).mean())
              for column in frame.columns}
    if "IP" not in found or (shares.get(found["IP"]) or 0) < 0.5:
        best = max(shares, key=lambda column: shares[column] or 0)
        if (shares[best] or 0) < 0.5:
            raise InventoryError("No column of server addresses was found. The sheet needs a column of IPv4 "
                                 "addresses (for example a column named IP).")
        if found.get("Host name") == best:
            found.pop("Host name")
        found["IP"] = best
    out = pd.DataFrame({target: text[found[target]].str.strip() if target in found else "" for target in UPLOAD_COLUMNS})
    return _clean(out)


def parse_text(text: str) -> tuple[pd.DataFrame, list[str]]:
    """(servers, notes) from pasted text: every IPv4 address in it, in order."""
    addresses = list(dict.fromkeys(_IP.findall(text or "")))
    if not addresses:
        raise InventoryError("No server address was found in the text.")
    return _clean(pd.DataFrame({"IP": addresses, "Host name": "", "Environment": "", "Role": ""}))


def parse_upload(content: bytes, filename: str) -> tuple[pd.DataFrame, list[str]]:
    """(servers, notes) from an uploaded .xlsx or .csv file."""
    return parse_table(_read_sheet(content, filename))


def _clean(frame: pd.DataFrame) -> tuple[pd.DataFrame, list[str]]:
    notes = []
    frame = frame.fillna("")
    valid = frame["IP"].map(_valid_ip)
    bad = int(valid.isna().sum())
    if bad:
        notes.append(f"{bad:,} row(s) without a valid IPv4 address were left out.")
    frame = frame[valid.notna()].assign(IP=valid.dropna())
    repeated = int(frame["IP"].duplicated().sum())
    if repeated:
        notes.append(f"{repeated:,} repeated address(es) were listed once.")
    frame = frame.drop_duplicates("IP")
    named = frame["Environment"].astype(str).str.strip().ne("")
    frame = frame.assign(Environment=frame["Environment"].map(environment_name),
                         **{"Host name": frame["Host name"].astype(str).str.slice(0, 120),
                            "Role": frame["Role"].astype(str).str.slice(0, 120)})
    unknown = int((named & frame["Environment"].eq("")).sum())
    if unknown:
        notes.append(f"{unknown:,} environment value(s) were not recognised as production or development and "
                     "were left empty.")
    if frame.empty:
        raise InventoryError("No valid server address is left in the list.")
    if len(frame) > MAX_SERVERS:
        raise InventoryError(f"The list has {len(frame):,} servers; one application takes {MAX_SERVERS:,} at most.")
    return frame[UPLOAD_COLUMNS].reset_index(drop=True), notes


def template() -> bytes:
    """A CSV to fill in. The addresses are documentation examples (RFC 5737), not real servers."""
    rows = [("192.0.2.10", "app-prod-01", PROD, "Application server"),
            ("192.0.2.11", "app-prod-02", PROD, "Database"),
            ("192.0.2.50", "app-dev-01", DEV, "Application server")]
    return pd.DataFrame(rows, columns=UPLOAD_COLUMNS).to_csv(index=False).encode("utf-8-sig")


# ------------------------------------------------------------------------------- the store ----
def load(path: Path | None = None) -> pd.DataFrame:
    """Every stored row (all applications). Empty when nothing was uploaded yet."""
    path = path or inventory_file()
    if not path.exists():
        return pd.DataFrame(columns=COLUMNS)
    frame = pd.read_csv(path, dtype=str, keep_default_na=False, encoding="utf-8-sig")
    for column in COLUMNS:
        if column not in frame:
            frame[column] = ACTIVE if column == "Status" else ""
    frame["Status"] = frame["Status"].where(frame["Status"].isin([ACTIVE, WAITING]), ACTIVE)
    frame[TRUTH] = frame[TRUTH].where(frame[TRUTH] == YES, "")
    return frame[COLUMNS]


def _write(frame: pd.DataFrame, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    frame[COLUMNS].to_csv(temporary, index=False, encoding="utf-8-sig", lineterminator="\n")
    if os.name == "posix":
        os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def _check_application(application: str) -> str:
    application = str(application or "").strip()
    if not application:
        raise InventoryError("Choose an application first.")
    return application


def clean_rows(frame: pd.DataFrame) -> tuple[pd.DataFrame, list[str]]:
    """(servers, notes) from rows edited on the page: empty rows go, the rest is checked like an upload."""
    frame = frame.reindex(columns=UPLOAD_COLUMNS).astype("string").fillna("")
    frame = frame.assign(**{column: frame[column].str.strip() for column in UPLOAD_COLUMNS})
    return _clean(frame[filled_rows(frame)])


def filled_rows(frame: pd.DataFrame) -> pd.Series:
    """Which rows of a table of text have anything in them (also right for a table without rows)."""
    return pd.Series([any(str(value).strip() for value in row) for row in frame.itertuples(index=False)],
                     index=frame.index, dtype=bool)


def save(application: str, servers: pd.DataFrame, by: str, waiting: Iterable[str] = (), confirmed: bool = False,
         path: Path | None = None, keep_waiting: bool = False) -> pd.DataFrame:
    """Replace the application's stored list with ``servers`` (IP, Host name, Environment, Role).

    ``waiting`` are addresses that need an admin's confirmation before they count. ``confirmed`` marks
    the other rows as confirmed by the uploader (an admin, or a user without a limit). A server that was
    already confirmed for this application stays confirmed: an admin said it belongs here. Whether the
    list is the source of truth stays as it was. ``keep_waiting`` keeps the stored rows that still wait
    for an admin and are not in ``servers`` (an edit of the list on the page does not show them).
    Returns the rows stored.
    """
    application = _check_application(application)
    servers, _ = _clean(servers.reindex(columns=UPLOAD_COLUMNS).astype("string").fillna(""))
    held = set(waiting)
    by = by or "unknown"
    path = path or inventory_file()
    with _LOCK:
        stored = load(path)
        old = stored[stored["Application"] == application]
        vouched = {address: who for address, who, status in zip(old["IP"], old["Confirmed by"], old["Status"])
                   if status == ACTIVE and str(who).strip()}
        status = servers["IP"].map(lambda address: WAITING if address in held and address not in vouched else ACTIVE)
        confirmed_by = [vouched.get(address) or (by if confirmed and state == ACTIVE else "")
                        for address, state in zip(servers["IP"], status)]
        rows = servers.assign(Application=application, Status=status,
                              **{"Uploaded by": by, "Uploaded at": _now(), "Confirmed by": confirmed_by,
                                 TRUTH: YES if old[TRUTH].eq(YES).any() else ""})[COLUMNS]
        if keep_waiting:
            still = old[(old["Status"] == WAITING) & ~old["IP"].isin(set(rows["IP"]))]
            rows = pd.concat([rows, still.assign(**{TRUTH: rows[TRUTH].iloc[0]})], ignore_index=True)
        _write(pd.concat([stored[stored["Application"] != application], rows], ignore_index=True), path)
    return rows


def remove(application: str, path: Path | None = None) -> int:
    """Delete the application's stored list. Returns how many rows went."""
    path = path or inventory_file()
    with _LOCK:
        stored = load(path)
        keep = stored[stored["Application"] != application]
        if len(keep) != len(stored):
            _write(keep, path)
    return len(stored) - len(keep)


def confirm(application: str, addresses: Iterable[str], by: str, path: Path | None = None) -> int:
    """An admin confirms waiting rows of an application. Returns how many became active."""
    wanted = set(addresses)
    path = path or inventory_file()
    with _LOCK:
        stored = load(path)
        mask = (stored["Application"] == application) & stored["IP"].isin(wanted) & (stored["Status"] == WAITING)
        if mask.any():
            stored.loc[mask, "Status"] = ACTIVE
            stored.loc[mask, "Confirmed by"] = by or "admin"
            _write(stored, path)
    return int(mask.sum())


def reject(application: str, addresses: Iterable[str], path: Path | None = None) -> int:
    """An admin drops waiting rows of an application. Returns how many were removed."""
    wanted = set(addresses)
    path = path or inventory_file()
    with _LOCK:
        stored = load(path)
        mask = (stored["Application"] == application) & stored["IP"].isin(wanted) & (stored["Status"] == WAITING)
        if mask.any():
            _write(stored[~mask], path)
    return int(mask.sum())


# -------------------------------------------------------------------- source of truth ----
def not_listed(application: str) -> str:
    """Where a server goes that the reports file under ``application`` and its source-of-truth list leaves out."""
    return f"{application} (not in its inventory)"


def truth_applications(stored: pd.DataFrame | None = None) -> list[str]:
    """Applications whose inventory is the source of truth (and has at least one active server)."""
    stored = load() if stored is None else stored
    rows = stored[(stored[TRUTH] == YES) & (stored["Status"] == ACTIVE)]
    return sorted(rows["Application"].unique(), key=str.casefold)


def is_truth(application: str, stored: pd.DataFrame | None = None) -> bool:
    return application in truth_applications(stored)


def set_truth(application: str, on: bool, by: str, path: Path | None = None) -> int:
    """Make the application's inventory the source of truth, or stop. Returns how many rows it has.

    Switching it on is an admin's statement that the list is right, so the active rows nobody confirmed
    yet become confirmed by that admin. Rows that wait for an admin keep waiting.
    """
    application = _check_application(application)
    path = path or inventory_file()
    with _LOCK:
        stored = load(path)
        mine = stored["Application"] == application
        active = mine & (stored["Status"] == ACTIVE)
        if on and not active.any():
            raise InventoryError("This application has no server list that counts yet. Add its servers first.")
        if mine.any():
            stored.loc[mine, TRUTH] = YES if on else ""
            if on:
                unconfirmed = active & stored["Confirmed by"].astype(str).str.strip().eq("")
                stored.loc[unconfirmed, "Confirmed by"] = by or "admin"
            _write(stored, path)
    return int(mine.sum())


@dataclass
class Truth:
    """What the source-of-truth inventories change, for one set of servers."""
    applications: list[str] = field(default_factory=list)            # applications whose list is the truth
    moves: dict[str, str] = field(default_factory=dict)              # address -> the application it counts as now
    environments: dict[str, str] = field(default_factory=dict)       # address -> the environment its list gives

    def __bool__(self) -> bool:
        return bool(self.moves or self.environments)


def truth(stored: pd.DataFrame, labels: Mapping[str, str]) -> Truth:
    """How the source-of-truth inventories refile the servers in ``labels`` (address -> the application the
    reports give it).

    The same for every viewer, so it only moves a server away from another application on a confirmed
    row. When two source-of-truth lists name one server, the first application by name gets it.
    """
    applications = truth_applications(stored)
    if not applications:
        return Truth()
    active = stored[(stored["Status"] == ACTIVE) & stored["Application"].isin(applications)]
    members = {application: set(rows["IP"]) for application, rows in active.groupby("Application")}
    claimed: dict[str, str] = {}
    environments: dict[str, str] = {}
    for application in applications:
        rows = active[active["Application"] == application]
        for address, who, environment in zip(rows["IP"], rows["Confirmed by"], rows["Environment"]):
            if address in labels and address not in claimed and (str(who).strip() or labels[address] == application):
                claimed[address] = application
                if environment:
                    environments[address] = environment
    moves: dict[str, str] = {}
    for address, label in labels.items():
        target = claimed.get(address)
        if target is None and label in members and address not in members[label]:
            target = not_listed(label)
        if target is not None and target != label:
            moves[address] = target
    return Truth(applications, moves, environments)


def relabel(frame: pd.DataFrame, moves: Mapping[str, str]) -> pd.DataFrame:
    """``frame`` with Applications as the source-of-truth inventories say. The reports' own label stays in
    "Report Application"."""
    if frame.empty or not moves or "Device Name" not in frame or "Applications" not in frame:
        return frame
    target = frame["Device Name"].map(moves)
    changed = target.notna()
    if not changed.any():
        return frame
    if "Report Application" not in frame:
        frame = frame.assign(**{"Report Application": frame["Applications"]})
    else:
        before = frame["Report Application"]
        frame = frame.assign(**{"Report Application": before.where(before.notna() | ~changed, frame["Applications"])})
    return frame.assign(Applications=frame["Applications"].where(~changed, target))


def with_environments(frame: pd.DataFrame, environments: Mapping[str, str]) -> pd.DataFrame:
    """``frame`` (Device Name, Environment, Env Source) with the environments the source-of-truth lists give."""
    if frame.empty or not environments or "Environment" not in frame:
        return frame
    given = frame["Device Name"].map(environments)
    if not given.notna().any():
        return frame
    out = frame.assign(Environment=frame["Environment"].where(given.isna(), given))
    if "Env Source" in out:
        out["Env Source"] = out["Env Source"].where(given.isna(), SOURCE)
    return out


def servers_of(application: str, stored: pd.DataFrame | None = None, active_only: bool = True) -> pd.DataFrame:
    """The stored rows of one application (only the active ones unless asked otherwise)."""
    stored = load() if stored is None else stored
    rows = stored[stored["Application"] == application]
    return rows[rows["Status"] == ACTIVE] if active_only else rows


def summary(stored: pd.DataFrame | None = None) -> pd.DataFrame:
    """One row per application with a stored list: Servers, Waiting, Uploaded by, Uploaded at."""
    stored = load() if stored is None else stored
    if stored.empty:
        return pd.DataFrame(columns=["Application", "Servers", "Waiting", TRUTH, "Uploaded by", "Uploaded at"])
    grouped = stored.assign(_waiting=stored["Status"].eq(WAITING)).groupby("Application", sort=True).agg(
        Servers=("IP", "size"), Waiting=("_waiting", "sum"),
        **{"Uploaded by": ("Uploaded by", "last"), "Uploaded at": ("Uploaded at", "last")}).reset_index()
    truthful = set(truth_applications(stored))
    grouped.insert(3, TRUTH, grouped["Application"].map(lambda name: YES if name in truthful else "No"))
    return grouped.astype({"Servers": "int64", "Waiting": "int64"})


def needs_confirmation(servers: pd.DataFrame, report_application: dict[str, str],
                       allowed: Iterable[str] | None) -> set[str]:
    """Addresses of an upload that must wait for an admin.

    ``report_application`` maps each address in the reports to the application the reports give it.
    ``allowed`` are the applications the uploader's account is limited to (None: no limit, nothing waits).
    A server the reports do not know cannot show anybody's findings, so it does not wait.
    """
    if allowed is None:
        return set()
    allowed = set(allowed)
    return {address for address in servers["IP"]
            if address in report_application and report_application[address] not in allowed}


def honoured(rows: pd.DataFrame, report_application: dict[str, str], allowed: Iterable[str] | None) -> pd.DataFrame:
    """The active rows that count for a viewer limited to ``allowed`` applications (None: every active row).

    For a limited viewer a row counts when it is confirmed, when the reports do not know its server, or
    when the reports give the server to one of the viewer's own applications.
    """
    rows = rows[rows["Status"] == ACTIVE]
    if allowed is None or rows.empty:
        return rows
    allowed = set(allowed)
    inside = rows["IP"].map(lambda address: report_application.get(address) is None
                            or report_application[address] in allowed)
    return rows[rows["Confirmed by"].astype(str).str.strip().ne("") | inside]


def compare(inventory_addresses: Iterable[str], report_addresses: Iterable[str]) -> dict[str, list[str]]:
    """Where the application's inventory and the reports' label for it agree and differ."""
    listed, labelled = set(inventory_addresses), set(report_addresses)

    def ordered(addresses: set[str]) -> list[str]:
        return sorted(addresses, key=lambda address: tuple(int(part) for part in address.split(".")))

    return {"both": ordered(listed & labelled), "inventory_only": ordered(listed - labelled),
            "report_only": ordered(labelled - listed)}
