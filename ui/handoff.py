"""Moving between pages with the work already filled in: an application's view, its schedule, its email.

Also keeps the schedules a user approved during the session, so the email for that application carries
the approved schedule and not just a proposal. An approval lasts while every server in the plan still
has something to fix and the plan has not finished; it is not stored on disk.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

import streamlit as st

from ui import account, state

_APPROVED = "approved_plans"


def _servers(plan: dict[str, Any]) -> set[str]:
    return {server for wave in plan.get("waves") or [] for server in wave["servers"]}


def approve(application: str, plan: dict[str, Any], now: datetime, covers: str = "") -> None:
    """Keep ``plan`` as the agreed schedule. ``covers`` says so when it is not for every server
    ("only the servers that need a reboot")."""
    st.session_state.setdefault(_APPROVED, {})[application] = {
        "plan": plan, "by": account.name() or "the dashboard user", "at": now, "covers": covers}


def withdraw(application: str) -> None:
    st.session_state.get(_APPROVED, {}).pop(application, None)


def approved(application: str, pending: set[str], now: datetime) -> dict[str, Any] | None:
    """The approval for this application ({plan, by, at, covers}), or None.

    ``pending`` are the application's servers that still have something to fix. An approval whose plan
    has finished, or names a server that is no longer one of them, is stale and is dropped.
    """
    saved = st.session_state.get(_APPROVED, {}).get(application)
    if not saved:
        return None
    waves = saved["plan"].get("waves") or []
    finished = not waves or max(wave["end"] for wave in waves) <= now
    if finished or not _servers(saved["plan"]) <= set(pending):
        withdraw(application)
        return None
    return saved


def same_plan(one: dict[str, Any], other: dict[str, Any]) -> bool:
    """Whether two plans put the same servers in the same waves and windows (times inside a window aside)."""
    def shape(plan: dict[str, Any]) -> list[tuple]:
        return [(wave["name"], tuple(wave["servers"]), tuple(window["slot_id"] for window in wave.get("windows", [])))
                for wave in plan.get("waves", [])]
    return shape(one) == shape(other)


def _open(page: str) -> None:
    target = state.pages().get(page)
    if target is not None:
        st.switch_page(target)


def can_open(page: str) -> bool:
    return page in state.pages()


def open_application(application: str) -> None:
    st.session_state["a_app"] = application
    _open("application")


def open_schedule(application: str, servers: str = "all") -> None:
    """The Fix Schedule page for this application, every check included, waves sized by its work.
    ``servers`` is the choice of which servers to plan (workflows.schedule.SERVER_CHOICES)."""
    st.session_state["s_app"] = application
    st.session_state["s_wave_mode"] = "automatic"
    st.session_state["s_servers"] = servers
    st.session_state.pop("s_include", None)
    _open("schedule")


def open_email(application: str, servers: bool = True, schedule: bool = True) -> None:
    """The Email report page for this application alone, with its analysis switched on."""
    st.session_state["e_apps"] = [application]
    st.session_state["e_kinds"] = True
    st.session_state["e_servers"] = servers
    st.session_state["e_schedule"] = schedule
    _open("email")
