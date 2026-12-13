"""Find, validate, normalise and cache the three security reports.

* Vulnerability report  -> one row per open finding per server
* MBSS report           -> one row per failed baseline control per server
* CS Controls report    -> one row per server with the state of each security control. What counts
                           as a gap is the list in CS_GAP_VALUES and nothing else.

Excel parsing is slow, so every file is parsed once and stored as Parquet under
.cache/, keyed by path, size and modification time. A changed file is re-parsed.
Next to each Parquet file sit two small files: ``.meta.json`` (the report date, row count and
skipped sheets) and ``.summary-*.parquet`` (per-server counts for the weekly trend).

A file's week comes from its data, not from the file system: the latest "Last Scan Date Time"
(vulnerabilities) or "Evaluation Date" (MBSS). The CS report has no date column, so it uses the
date the workbook was last saved, or the file's modification time. A date set on the Settings page
(``report_dates.json`` next to the reports) wins over all of these.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import tempfile
import threading
import time
import zipfile
from dataclasses import dataclass, replace
from datetime import date, datetime
from pathlib import Path
from typing import Callable

import pandas as pd

import settings

log = logging.getLogger(__name__)

LOADER_VERSION = "6"  # bump when normalisation changes, to invalidate cached Parquet

VULN = "vulnerabilities"
MBSS = "mbss"
CS = "cs_controls"
KIND_LABEL = {VULN: "Vulnerability report", MBSS: "MBSS report", CS: "CS Controls report"}

_NAME_HINT = {VULN: r"vulnerab", MBSS: r"mbss", CS: r"cs[\s_\-]*control"}
_HEADER_HINT = {VULN: {"Qualys ID", "Severity"}, MBSS: {"MBSS Score"}, CS: {"Antivirus", "SIEM"}}

# Column names that changed between report versions -> the name used in this app.
ALIASES = {
    "Department": "Department Name",
    "Application Name": "Applications",
    "Application": "Applications",
}

REQUIRED = {
    VULN: ["Applications", "Device Name", "Title", "Severity", "Overall Status", "Ageing in Days",
           "SLA Breached?", "Operating System", "Description", "Solution", "Results"],
    MBSS: ["Applications", "Device Name", "Overall Status", "Criticality", "Control Description",
           "Qualys Control ID", "Remediation"],
    CS: ["Applications", "Device Name", "Antivirus", "EDR Server", "SIEM", "VM Integration", "Qualys Agent"],
}

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Minimal"]

# The controls that can count as a gap: name in this app -> (status column, score column or None).
# "Obsolete OS" and "Attivo" are not in every CS report; a control whose column is missing is left out
# of every count and chart (its state is NOT_REPORTED).
CS_CONTROLS = {
    "Supported OS": ("Obsolete OS", None),
    "Vulnerability scan": ("VM Integration", "VM Score"),
    "EDR": ("EDR Server", "EDR Score"),
    "Antivirus": ("Antivirus", "AV Score"),
    "SIEM": ("SIEM", "SIEM Score"),
    "Attivo": ("Attivo", "Attivo Score"),
    "Qualys agent": ("Qualys Agent", None),
}
# What makes a gap: the report's own wording per control ("" is a blank cell). Nothing else is a gap.
# Compared without regard to case or extra spaces; "Not Rechable" is how the report spells it.
CS_GAP_VALUES = {
    "Supported OS": ("Yes",),
    "Vulnerability scan": ("Not Reachable", "Not Rechable", "Scanned without Authentication"),
    "EDR": ("Not Implemented",),
    "Antivirus": ("Not Implemented",),
    "SIEM": ("Not Implemented",),
    "Attivo": ("Not Implemented",),
    "Qualys agent": ("Not Implemented", ""),
}
_CS_GAP = {control: {value.lower() for value in values} for control, values in CS_GAP_VALUES.items()}
# Report fields that are shown but never counted as a gap.
CS_OTHER_FIELDS = ["EDR Source", "PAM-NIAM-ISE", "PAM Score"]
NOT_REPORTED = "Not in report"       # the state of a control whose column this report does not have
CS_STATES = ["Implemented", "Partial", "Gap", "Exception", "Not supported", "Not in scope", "Unknown"]
CS_GAP_STATES = ["Gap", "Partial"]
_CS_IMPLEMENTED = {"implemented", "scanned with authentication"}
_CS_IMPLEMENTED_FOR = {"Supported OS": {"no"}}      # "Obsolete OS: No" is the good answer
_CS_NOT_IN_SCOPE = {"not applicable", "out of scope", "scanned - authentication not applicable", "n/a"}
# Other spellings of the optional columns -> the name used here (compared in lower case).
_CS_HEADERS = {
    "obsolete os": "Obsolete OS", "obsolete operating system": "Obsolete OS", "os obsolete": "Obsolete OS",
    "attivo": "Attivo", "attivo agent": "Attivo", "attivo score": "Attivo Score",
}


class SchemaError(ValueError):
    """The file does not look like the expected report."""


# Column that dates each report (its "week"). The CS report has none.
REPORT_DATE_COLUMN = {VULN: "Last Scan Date Time", MBSS: "Evaluation Date"}
FILE_DATE = "file date"
USER_DATE = "set by user"            # date_source of a file whose week was chosen on the Settings page
DATES_FILE = "report_dates.json"     # those choices, next to the report files

# What identifies one finding across weeks.
FINDING_KEY = {VULN: ["Device Name", "Qualys ID", "Port Number"], MBSS: ["Device Name", "Qualys Control ID"],
               CS: ["Device Name"]}


@dataclass(frozen=True)
class FileInfo:
    """One report file and the date of the data inside it."""
    path: Path
    kind: str
    report_date: datetime          # always set: falls back to the file date
    date_source: str               # the column the date came from, or FILE_DATE
    rows: int | None = None
    skipped_sheets: tuple[str, ...] = ()
    error: str | None = None
    found: tuple[datetime, str] | None = None   # the file's own date and source, when the user set another

    @property
    def found_date(self) -> datetime:
        """The date found in the file itself, whatever the user chose."""
        return self.found[0] if self.found else self.report_date

    @property
    def found_source(self) -> str:
        return self.found[1] if self.found else self.date_source


# ---------------------------------------------------------------- discovery ----
def sniff_kind(path: Path) -> str | None:
    """Work out which report a file is: by name first, then by its header row."""
    name = path.name.lower()
    for kind, pattern in _NAME_HINT.items():
        if re.search(pattern, name):
            return kind
    try:
        import openpyxl

        workbook = openpyxl.load_workbook(path, read_only=True)
        header = {str(cell) for cell in next(workbook.worksheets[0].iter_rows(values_only=True)) if cell}
        workbook.close()
    except Exception:  # noqa: BLE001 - unreadable file is simply "not a report"
        return None
    for kind, columns in _HEADER_HINT.items():
        if columns <= header:
            return kind
    return None


def describe_files(folder: Path) -> dict[str, list[FileInfo]]:
    """Report files in ``folder`` grouped by kind, newest report date first.

    "Newest" is the date of the data inside the file (see FileInfo), so uploading last week's
    file after this week's does not make the old one the default. The first call for a new file
    parses it once (the result is cached); later calls read a small sidecar file.
    """
    found: dict[str, list[FileInfo]] = {VULN: [], MBSS: [], CS: []}
    if not folder.exists():
        return found
    for path in folder.glob("*.xls*"):
        if path.name.startswith("~$"):
            continue
        kind = sniff_kind(path)
        if kind:
            found[kind].append(file_info(kind, path))
    for infos in found.values():
        infos.sort(key=lambda info: (info.report_date, info.path.stat().st_mtime), reverse=True)
    return found


def discover_files(folder: Path) -> dict[str, list[Path]]:
    """Report files in ``folder`` grouped by kind, newest report date first."""
    return {kind: [info.path for info in infos] for kind, infos in describe_files(folder).items()}


# ------------------------------------------------------------------ reading ----
def _cache_stem(kind: str, path: Path) -> str:
    stat = path.stat()
    key = f"{path.resolve()}|{stat.st_size}|{stat.st_mtime_ns}|{LOADER_VERSION}"
    return f"{kind}-{hashlib.sha1(key.encode()).hexdigest()[:16]}"


def _cache_file(kind: str, path: Path) -> Path:
    return settings.cache_dir() / f"{_cache_stem(kind, path)}.parquet"


def _write_atomic(target: Path, write: Callable[[Path], None]) -> None:
    """Write to a temporary file first, so a crash or a second user never leaves a half-written cache.

    Every call gets its own temporary file: Streamlit serves all users from one process, so two
    sessions reading a new report at the same time would otherwise write to the same one. Cache
    files are keyed by their source file, so when another session moved its copy in first (and
    Windows will not replace a file that is open), that copy is just as good and this one is dropped.
    """
    handle, name = tempfile.mkstemp(dir=target.parent, prefix=f"{target.name}.", suffix=".tmp")
    os.close(handle)
    temporary = Path(name)
    try:
        write(temporary)
        try:
            os.replace(temporary, target)
        except OSError:
            if not target.exists():
                raise
    finally:
        temporary.unlink(missing_ok=True)


def _read_sheets(path: Path) -> dict[str, pd.DataFrame]:
    try:
        return pd.read_excel(path, sheet_name=None, engine="calamine")
    except ImportError:
        return pd.read_excel(path, sheet_name=None)


def _clean_platform(values: pd.Series) -> pd.Series:
    return values.astype("string").str.strip().str.rstrip(":").str.strip()


def _combine(path: Path, kind: str, skipped: list[str] | None = None) -> pd.DataFrame:
    """Read every sheet, apply aliases, check required columns, add Platform.

    A sheet without the required columns (a summary or pivot sheet) is skipped and named in
    ``skipped``; the file is rejected only when no sheet has them.
    """
    frames, problems = [], []
    for sheet, frame in _read_sheets(path).items():
        if frame.empty:
            continue
        frame = frame.loc[:, [c for c in frame.columns if not str(c).startswith("Unnamed")]]
        frame = frame.rename(columns={old: new for old, new in ALIASES.items()
                                      if old in frame.columns and new not in frame.columns})
        missing = [column for column in REQUIRED[kind] if column not in frame.columns]
        if missing:
            problems.append(f"sheet '{sheet}' is missing columns: {', '.join(missing)}. "
                            f"Found: {', '.join(map(str, frame.columns[:12]))} ...")
            continue
        department = frame["Department Name"] if "Department Name" in frame.columns else pd.Series(sheet, index=frame.index)
        frame["Platform"] = _clean_platform(department).fillna(sheet)
        frames.append(frame)
    if not frames and problems:
        raise SchemaError(f"{path.name}: {problems[0]}")
    if not frames:
        raise SchemaError(f"{path.name} has no data rows.")
    for problem in problems:
        log.warning("%s: skipped %s", path.name, problem)
        if skipped is not None:
            skipped.append(problem)
    combined = pd.concat(frames, ignore_index=True)
    for column in ("Applications", "Device Name"):
        combined[column] = combined[column].astype("string").str.strip()
    combined = combined.dropna(subset=["Device Name"])
    combined["Applications"] = combined["Applications"].fillna("(no application)")
    return combined


def _to_parquet_safe(frame: pd.DataFrame) -> pd.DataFrame:
    for column in frame.columns:
        if frame[column].dtype == object:
            frame[column] = frame[column].astype("string")
    return frame


def _load(kind: str, path: Path, prepare) -> pd.DataFrame:
    cache = _cache_file(kind, path)
    if cache.exists():
        return pd.read_parquet(cache)
    skipped: list[str] = []
    frame = _to_parquet_safe(prepare(_combine(path, kind, skipped)))
    _write_atomic(cache, lambda target: frame.to_parquet(target, index=False))
    _write_meta(kind, path, frame, skipped)
    return frame


def _dates(values: pd.Series) -> pd.Series:
    return pd.to_datetime(values, errors="coerce", format="mixed")


# ------------------------------------------------------------- report dates ----
_INFO: dict[str, FileInfo] = {}   # in-process copy of the .meta.json files


def _meta_file(kind: str, path: Path) -> Path:
    return settings.cache_dir() / f"{_cache_stem(kind, path)}.meta.json"


def file_date(path: Path) -> datetime:
    """When the workbook was last saved (kept when the file is copied or uploaded), else its mtime."""
    try:
        with zipfile.ZipFile(path) as archive:
            core = archive.read("docProps/core.xml").decode("utf-8", "replace")
        found = re.search(r"<dcterms:modified[^>]*>([^<]+)</dcterms:modified>", core)
        if found:
            saved = pd.Timestamp(found.group(1).strip())
            return (saved.tz_convert(None) if saved.tzinfo else saved).to_pydatetime()
    except Exception:  # noqa: BLE001 - not a zip, no core properties, odd date: use the file system
        pass
    return datetime.fromtimestamp(path.stat().st_mtime)


def report_date(kind: str, frame: pd.DataFrame) -> datetime | None:
    """Latest date in the report's date column (the week the data belongs to), or None."""
    column = REPORT_DATE_COLUMN.get(kind)
    if not column or column not in frame or frame.empty:
        return None
    latest = pd.to_datetime(frame[column], errors="coerce").max()
    return None if pd.isna(latest) else latest.to_pydatetime()


def _write_meta(kind: str, path: Path, frame: pd.DataFrame, skipped: list[str]) -> FileInfo:
    from_data = report_date(kind, frame)
    info = FileInfo(path, kind, from_data or file_date(path),
                    REPORT_DATE_COLUMN[kind] if from_data else FILE_DATE, len(frame), tuple(skipped))
    payload = {"kind": kind, "report_date": info.report_date.isoformat(), "date_source": info.date_source,
               "rows": info.rows, "skipped_sheets": list(info.skipped_sheets)}
    _write_atomic(_meta_file(kind, path), lambda target: target.write_text(json.dumps(payload), "utf-8"))
    _INFO[_cache_stem(kind, path)] = info
    return info


def _read_meta(kind: str, path: Path) -> FileInfo | None:
    meta = _meta_file(kind, path)
    if not meta.exists():
        return None
    try:
        payload = json.loads(meta.read_text("utf-8"))
        return FileInfo(path, kind, datetime.fromisoformat(payload["report_date"]), payload["date_source"],
                        payload.get("rows"), tuple(payload.get("skipped_sheets", ())))
    except (ValueError, KeyError, TypeError):
        return None


def file_info(kind: str, path: Path) -> FileInfo:
    """Report date, row count and skipped sheets of one file.

    The first call parses the workbook (and caches it as Parquet, so the dashboard's own read is
    then quick); later calls read the .meta.json sidecar. A file that cannot be read is dated by
    its file date and carries the error. A date chosen on the Settings page replaces the file's own
    (which is kept in ``found``).
    """
    return _with_chosen_date(_found_info(kind, path))


def _found_info(kind: str, path: Path) -> FileInfo:
    stem = _cache_stem(kind, path)
    if stem in _INFO:
        return _INFO[stem]
    info = _read_meta(kind, path)
    if info is None:
        try:
            frame = LOADERS[kind](path)
            info = _read_meta(kind, path) or _write_meta(kind, path, frame, [])
        except Exception as error:  # noqa: BLE001 - list the file anyway; the pages show the error
            info = FileInfo(path, kind, file_date(path), FILE_DATE, error=str(error))
    _INFO[stem] = info
    return info


# ------------------------------------------------------- chosen report dates ----
_DATES_LOCK = threading.Lock()   # every session is a thread of one process: one writer at a time


def chosen_dates(folder: Path) -> dict[str, dict]:
    """Report dates set on the Settings page: {file name: {"report_date": "YYYY-MM-DD", "size": bytes}}."""
    path = folder / DATES_FILE
    try:
        payload = json.loads(path.read_text("utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as error:
        log.warning("Ignoring %s: %s", path, error)
        return {}
    return payload if isinstance(payload, dict) else {}


def set_report_date(path: Path, day: date | None) -> None:
    """Put report file ``path`` in the week of ``day``; None goes back to the date found in the file.

    The choice is kept with the file's size, so it moves with a copy of the folder (to CML, say) but
    is dropped when a different file of the same name replaces it.
    """
    with _DATES_LOCK:
        choices = chosen_dates(path.parent)
        if day is None:
            if choices.pop(path.name, None) is None:
                return
        else:
            choices[path.name] = {"report_date": day.isoformat(), "size": path.stat().st_size}
        _write_atomic(path.parent / DATES_FILE,
                      lambda target: target.write_text(json.dumps(choices, indent=1, sort_keys=True), "utf-8"))


def _with_chosen_date(info: FileInfo) -> FileInfo:
    choice = chosen_dates(info.path.parent).get(info.path.name)
    if not isinstance(choice, dict):
        return info
    try:
        if int(choice["size"]) != info.path.stat().st_size:
            return info                              # another file now has this name
        day = datetime.fromisoformat(str(choice["report_date"]))
    except (KeyError, TypeError, ValueError, OSError):
        return info
    return replace(info, report_date=day, date_source=USER_DATE, found=(info.report_date, info.date_source))


# ------------------------------------------------------------------ uploads ----
_UPLOAD_PREFIX = "upload-"


def stage_upload(name: str, content) -> Path:
    """Save an uploaded file outside the data folder, so it can be checked before the pages see it.

    Staged files that were neither saved nor discarded are removed after a day.
    """
    cache = settings.cache_dir()
    for old in cache.glob(f"{_UPLOAD_PREFIX}*"):
        try:
            if old.is_dir() and time.time() - old.stat().st_mtime > 86400:
                for staged in old.iterdir():
                    discard_upload(staged)
                shutil.rmtree(old, ignore_errors=True)
        except (OSError, ValueError):
            pass
    folder = Path(tempfile.mkdtemp(dir=cache, prefix=_UPLOAD_PREFIX))
    target = folder / os.path.basename(name)
    target.write_bytes(content)
    return target


def _is_staged(path: Path) -> bool:
    return (path.parent.name.startswith(_UPLOAD_PREFIX)
            and path.parent.parent.resolve() == settings.cache_dir().resolve())


def _cache_files(kind: str | None, path: Path) -> list[Path]:
    """The Parquet cache and sidecars of one source file."""
    if not kind or not path.exists():
        return []
    return list(settings.cache_dir().glob(f"{_cache_stem(kind, path)}.*"))


def discard_upload(path: Path) -> None:
    """Remove a staged upload and its cached read."""
    if not _is_staged(path):
        raise ValueError(f"{path} is not a staged upload")
    for cached in _cache_files(sniff_kind(path) if path.exists() else None, path):
        cached.unlink(missing_ok=True)
    shutil.rmtree(path.parent, ignore_errors=True)


def adopt_upload(path: Path, folder: Path) -> Path:
    """Move a checked upload into the data folder, replacing a file of the same name.

    Its cached read moves with it (the file keeps its modification time), so it is not parsed again.
    """
    if not _is_staged(path):
        raise ValueError(f"{path} is not a staged upload")
    kind = sniff_kind(path)
    cached = _cache_files(kind, path)
    old_stem = _cache_stem(kind, path) if kind else ""
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / path.name
    try:
        os.replace(path, target)
    except OSError:
        shutil.move(path, target)    # another drive: copies, keeping the modification time
    if kind:
        new_stem = _cache_stem(kind, target)
        for source in cached:
            try:
                os.replace(source, source.with_name(new_stem + source.name[len(old_stem):]))
            except OSError:
                pass                 # the file is simply read again later
        _INFO.pop(old_stem, None)
    shutil.rmtree(path.parent, ignore_errors=True)
    return target


# ----------------------------------------------------------- weekly summary ----
SUMMARY_VERSION = "1"
SUMMARY_GROUP = ["Device Name", "Applications", "Platform"]
SUMMARY_COLUMNS = {
    VULN: ["Open findings", "Past SLA"] + SEVERITY_ORDER,
    MBSS: ["MBSS failed", "MBSS critical"],
    CS: ["CS servers", "CS gaps", "Servers with a CS gap"],
}


def key_text(values: pd.Series, numeric: bool = True) -> pd.Series:
    """Key values as comparable text: 443, 443.0 and ' 443' match; a blank key is ''.

    ``numeric=False`` only trims: a server address such as 10.1.2.0 must keep its last ".0".
    """
    text = values.astype("string").str.strip()
    return (text.str.replace(r"\.0$", "", regex=True) if numeric else text).fillna("")


def unique_findings(kind: str, frame: pd.DataFrame) -> pd.DataFrame:
    """One row per finding (FINDING_KEY), keys as text. A finding listed twice keeps its newest row.

    A key column the report lacks (an older report without "Port Number") counts as blank.
    """
    key = FINDING_KEY[kind]
    out = frame.assign(**{column: key_text(frame[column], numeric=column != "Device Name") if column in frame else ""
                          for column in key})
    column = REPORT_DATE_COLUMN.get(kind)
    if column in out.columns:
        out = out.sort_values(column, ascending=False, kind="stable")
    return out.drop_duplicates(key)


def summarise(kind: str, frame: pd.DataFrame, sla_days: dict[str, int] | None = None) -> pd.DataFrame:
    """Per-server counts for one report: the figures the weekly trend adds up.

    One row per (Device Name, Applications, Platform) with SUMMARY_COLUMNS[kind]. Findings are
    counted once per FINDING_KEY. ``sla_days`` (config.yaml) decides "Past SLA" like add_sla.
    """
    columns = SUMMARY_GROUP + SUMMARY_COLUMNS[kind]
    if frame.empty:
        return pd.DataFrame(columns=columns)
    if kind == VULN:
        unique = unique_findings(kind, frame)
        if "SLA Status" not in unique:
            unique = add_sla(unique, sla_days or {}, 0)
        parts = unique[SUMMARY_GROUP].assign(**{"Open findings": 1, "Past SLA": unique["SLA Status"].eq("Breached")})
        for severity in SEVERITY_ORDER:
            parts[severity] = unique["Severity"].eq(severity).fillna(False)
    elif kind == MBSS:
        unique = unique_findings(kind, frame)
        parts = unique[SUMMARY_GROUP].assign(**{"MBSS failed": 1,
                                                "MBSS critical": unique["Criticality"].eq("Critical").fillna(False)})
    else:
        parts = frame[SUMMARY_GROUP].assign(**{"CS servers": 1, "CS gaps": frame["Gaps"], "Servers with a CS gap": frame["Gaps"].gt(0)})
    summary = parts.groupby(SUMMARY_GROUP, dropna=False, as_index=False).sum()
    summary[SUMMARY_COLUMNS[kind]] = summary[SUMMARY_COLUMNS[kind]].astype("int64")
    return summary[columns]


def load_summary(kind: str, path: Path) -> pd.DataFrame:
    """summarise() for one file, stored next to its Parquet cache so the trend reads it in milliseconds."""
    sla_days = settings.load_config().get("sla_days", {}) if kind == VULN else {}
    tag = hashlib.sha1(f"{SUMMARY_VERSION}|{sorted(sla_days.items())}".encode()).hexdigest()[:8]
    target = settings.cache_dir() / f"{_cache_stem(kind, path)}.summary-{tag}.parquet"
    if target.exists():
        return pd.read_parquet(target)
    summary = summarise(kind, LOADERS[kind](path), sla_days)
    _write_atomic(target, lambda temporary: summary.to_parquet(temporary, index=False))
    return summary


# ------------------------------------------------------------ vulnerabilities ----
def _prepare_vulnerabilities(frame: pd.DataFrame) -> pd.DataFrame:
    frame = frame.drop(columns=["Authentication Summary"], errors="ignore")  # large HTML, never used
    frame = frame[frame["Overall Status"].astype("string").str.strip().str.lower() == "open"].copy()
    frame["Ageing in Days"] = pd.to_numeric(frame["Ageing in Days"], errors="coerce").fillna(0).astype(int)
    frame["Severity"] = frame["Severity"].astype("string").str.strip().str.title()
    for column in ("Date First Found", "Date Last Found", "Last Scan Date Time"):
        if column in frame.columns:
            frame[column] = _dates(frame[column])
    return frame


def load_vulnerabilities(path: Path) -> pd.DataFrame:
    return _load(VULN, path, _prepare_vulnerabilities)


def add_sla(frame: pd.DataFrame, sla_days: dict[str, int], due_soon_days: int) -> pd.DataFrame:
    """Add SLA Days, SLA Remaining Days and SLA Status (Breached / Due soon / Within SLA)."""
    frame["SLA Days"] = frame["Severity"].map(sla_days).astype("Int64")
    frame["SLA Remaining Days"] = frame["SLA Days"] - frame["Ageing in Days"]
    breached = frame["SLA Breached?"].astype("string").str.strip().eq("Non-Compliant") | (frame["SLA Remaining Days"] < 0)
    due_soon = ~breached & (frame["SLA Remaining Days"] <= due_soon_days)
    frame["SLA Status"] = "Within SLA"
    frame.loc[due_soon.fillna(False), "SLA Status"] = "Due soon"
    frame.loc[breached.fillna(False), "SLA Status"] = "Breached"
    return frame


# ------------------------------------------------------------------------ MBSS ----
def _prepare_mbss(frame: pd.DataFrame) -> pd.DataFrame:
    frame = frame[frame["Overall Status"].astype("string").str.strip().str.lower() == "failed"].copy()
    frame["Criticality"] = frame["Criticality"].astype("string").str.strip().str.title()
    frame["Qualys Control ID"] = frame["Qualys Control ID"].astype("string")
    for column in ("Evaluation Date", "Posture Modified Date", "Last Compliance Scan Date Time"):
        if column in frame.columns:
            frame[column] = _dates(frame[column])
    if {"Evaluation Date", "Posture Modified Date"} <= set(frame.columns):
        frame["Days Failing"] = (frame["Evaluation Date"] - frame["Posture Modified Date"]).dt.days.clip(lower=0)
    # The report has no OS column; infer the baseline family from the remediation wording per policy.
    text = (frame["Remediation"].astype("string").fillna("") + " " + frame["Control Description"].astype("string").fillna("")).str.lower()
    windows = text.str.contains(r"via gp|group policy|registry|hklm|windows", regex=True)
    share = windows.groupby(frame["Policy ID"] if "Policy ID" in frame.columns else frame["Platform"]).transform("mean")
    frame["OS Family"] = share.gt(0.5).map({True: "Windows", False: "Linux"})
    return frame


def load_mbss(path: Path) -> pd.DataFrame:
    return _load(MBSS, path, _prepare_mbss)


# ----------------------------------------------------------------- CS controls ----
def _cs_wording(values: pd.Series) -> pd.Series:
    """Status wording as it is compared: lower case, single spaces, a blank cell as ""."""
    return values.astype("string").fillna("").str.strip().str.lower().str.replace(r"\s+", " ", regex=True)


def cs_is_gap(control: str, wording: object) -> bool:
    """Whether one status value of ``control`` counts as a gap ("(blank)" and None stand for a blank cell)."""
    text = "" if wording is None or pd.isna(wording) else " ".join(str(wording).split()).lower()
    return ("" if text == "(blank)" else text) in _CS_GAP.get(control, ())


def _cs_state(control: str, status: pd.Series, score: pd.Series | None) -> pd.Series:
    """The state of one control per server. Only the values in CS_GAP_VALUES make a gap.

    A wording that is neither a gap nor one of the known good / exception / not-in-scope answers is
    "Unknown": it is shown, and counted neither as a gap nor as covered.
    """
    text = _cs_wording(status)
    state = pd.Series("Unknown", index=status.index, dtype="string")
    state[text.isin(_CS_IMPLEMENTED | _CS_IMPLEMENTED_FOR.get(control, set()))] = "Implemented"
    state[text.isin(_CS_NOT_IN_SCOPE)] = "Not in scope"
    state[text.str.startswith("not supported")] = "Not supported"
    state[text.str.contains("exception")] = "Exception"
    state[text.isin(_CS_GAP.get(control, ()))] = "Gap"
    if score is not None:
        # The status wording decides. The score is only used to spot partial coverage (0 < score < 1),
        # so a row that says "Not Implemented" is never shown as covered.
        numeric = pd.to_numeric(score, errors="coerce")
        state[numeric.gt(0) & numeric.lt(1) & state.eq("Gap")] = "Partial"
    return state


def cs_gap_rule(control: str) -> str:
    """The gap rule of one control in words: 'Not Implemented or (blank)'."""
    shown = list(dict.fromkeys("(blank)" if value == "" else value for value in CS_GAP_VALUES.get(control, ())
                               if value != "Not Rechable"))
    return " or ".join(shown)


def cs_controls_in(frame: pd.DataFrame) -> list[str]:
    """The controls this CS report has a column for, in CS_CONTROLS order."""
    return [control for control, (status_column, _) in CS_CONTROLS.items()
            if status_column in frame.columns and f"{control} State" in frame.columns]


def _prepare_cs(frame: pd.DataFrame) -> pd.DataFrame:
    known = {str(column).strip().lower(): str(column) for column in frame.columns}
    for spelling, name in _CS_HEADERS.items():
        if name not in frame.columns and spelling in known:
            frame = frame.rename(columns={known[spelling]: name})
    for control, (status_column, score_column) in CS_CONTROLS.items():
        if status_column not in frame.columns:
            frame[f"{control} State"] = pd.Series(NOT_REPORTED, index=frame.index, dtype="string")
            continue
        score = frame[score_column] if score_column and score_column in frame.columns else None
        frame[f"{control} State"] = _cs_state(control, frame[status_column], score)
    gaps = frame[[f"{control} State" for control in CS_CONTROLS]].isin(CS_GAP_STATES)
    frame["Gaps"] = gaps.sum(axis=1)
    names = list(CS_CONTROLS)
    frame["Controls with a gap"] = pd.Series(
        [", ".join(name for name, gap in zip(names, row) if gap) for row in gaps.to_numpy()],
        index=frame.index, dtype="string")
    if "Host Name" in frame.columns:
        frame["Host Name"] = frame["Host Name"].astype("string").replace({"N/A": pd.NA})
    return frame


def load_cs_controls(path: Path) -> pd.DataFrame:
    return _load(CS, path, _prepare_cs)


def cs_long(frame: pd.DataFrame) -> pd.DataFrame:
    """One row per server per control: Control, Status (report wording), Score, State (normalised).

    Controls the report has no column for are left out.
    """
    keep = [c for c in ("Device Name", "Host Name", "Applications", "Platform", "Environment") if c in frame.columns]
    parts = []
    for control in cs_controls_in(frame):
        status_column, score_column = CS_CONTROLS[control]
        part = frame[keep].copy()
        part["Control"] = control
        part["Status"] = frame[status_column].astype("string").fillna("(blank)")
        part["Score"] = (pd.to_numeric(frame[score_column], errors="coerce")
                         if score_column and score_column in frame.columns else float("nan"))
        part["State"] = frame[f"{control} State"]
        parts.append(part)
    if not parts:
        return pd.DataFrame(columns=keep + ["Control", "Status", "Score", "State"])
    return pd.concat(parts, ignore_index=True)


LOADERS = {VULN: load_vulnerabilities, MBSS: load_mbss, CS: load_cs_controls}
