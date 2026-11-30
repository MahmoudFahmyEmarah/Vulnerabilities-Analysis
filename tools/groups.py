"""Named groups of applications.

A group is a name and a list of application names ("Kafka team" -> CEM Kafka Prod, KAFKA_NonProd).
Groups do two jobs:

* access: an admin gives a platform owner one or more groups on the Users page, and that user then
  sees only those applications, on every page (tools.auth keeps the user's group names);
* filtering: every group a user may see is offered in the sidebar's Applications filter.

Groups live in a small JSON file next to the accounts (config.yaml -> auth.groups_file, by default
memory/store/app_groups.json; git-ignored). Application names are the ones the dashboard shows.
"""
from __future__ import annotations

import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import pandas as pd

import settings
from tools import auth

_NAME = re.compile(r"^[^\s].{0,58}[^\s]$")   # 2-60 characters, no space at either end
_LOCK = threading.Lock()


def groups_file() -> Path:
    relative = (settings.load_config().get("auth") or {}).get("groups_file") or "memory/store/app_groups.json"
    return settings.resolve(str(relative))


def check_name(name: str) -> str:
    name = " ".join(str(name or "").split())
    if not _NAME.match(name):
        raise auth.AuthError("Group names are 2–60 characters.")
    return name


def _read() -> dict[str, dict[str, Any]]:
    path = groups_file()
    if not path.exists():
        return {}
    with path.open(encoding="utf-8") as handle:
        return (json.load(handle) or {}).get("groups", {})


def _write(groups: dict[str, dict[str, Any]]) -> None:
    path = groups_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps({"groups": groups}, indent=2, ensure_ascii=False), encoding="utf-8")
    if os.name == "posix":
        os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def load_groups() -> dict[str, list[str]]:
    """Group name -> its application names."""
    return {name: list(group.get("applications", [])) for name, group in _read().items()}


def find(name: str) -> str | None:
    """The stored spelling of a group name (names are compared without regard to case), or None."""
    wanted = " ".join(str(name or "").split()).casefold()
    return next((known for known in _read() if known.casefold() == wanted), None)


def save_group(name: str, applications: Iterable[str], by: str = "", replace: bool = True) -> str:
    """Create a group or change its applications. Returns the name it is stored under.

    With ``replace`` false an existing group with other applications is an error, so a new group typed
    on the add-account form can never silently change what other users see.
    """
    name = check_name(name)
    wanted = sorted({str(app).strip() for app in applications if str(app).strip()}, key=str.casefold)
    if not wanted:
        raise auth.AuthError("Pick at least one application for the group.")
    with _LOCK:
        groups = _read()
        existing = next((known for known in groups if known.casefold() == name.casefold()), None)
        if existing is not None:
            if not replace and sorted(groups[existing].get("applications", []), key=str.casefold) != wanted:
                raise auth.AuthError(f"A group called '{existing}' already exists with other applications. "
                                     "Choose it from the groups list, or use another name.")
            name = existing
        entry = groups.get(name, {"created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                  "created_by": by})
        changed = entry.get("applications") != wanted
        groups[name] = {**entry, "applications": wanted}
        _write(groups)
    if changed:
        auth.audit("group saved", name, by, applications=len(wanted))
    return name


def users_of(name: str) -> list[str]:
    return sorted(user for user, account in auth.load_users().items() if name in (account.get("groups") or []))


def remove_group(name: str, by: str = "") -> None:
    """Delete a group. Refused while a user still has it, so nobody silently loses or gains access."""
    with _LOCK:
        groups = _read()
        if name not in groups:
            raise auth.AuthError(f"There is no group called '{name}'.")
        holders = users_of(name)
        if holders:
            raise auth.AuthError(f"'{name}' is still given to: {', '.join(holders)}. Change their access first.")
        del groups[name]
        _write(groups)
    auth.audit("group removed", name, by)


def applications_of(names: Iterable[str]) -> frozenset[str]:
    """Every application in the named groups. A group that no longer exists adds nothing."""
    known = load_groups()
    return frozenset(app for name in names for app in known.get(name, []))


def allowed_applications(user: str) -> frozenset[str] | None:
    """The applications this account may see, or None when it is not limited.

    Admins are never limited. A platform owner with no group sees everything; one with groups sees the
    applications of those groups only, and nothing at all if the groups are gone or empty.
    """
    account = auth.load_users().get(auth.normalise(user))
    if account is None or account.get("role") == auth.ADMIN:
        return None
    names = account.get("groups") or []
    return applications_of(names) if names else None


def limit(frame: pd.DataFrame, allowed: Iterable[str] | None) -> pd.DataFrame:
    """Rows of ``frame`` whose application is allowed (every row when ``allowed`` is None)."""
    if allowed is None or frame.empty or "Applications" not in frame:
        return frame
    return frame[frame["Applications"].isin(set(allowed))]
