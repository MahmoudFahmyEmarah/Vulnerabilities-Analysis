"""Key facts about the MBSS and CS Controls reports, worked out from the rows in scope.

The Overview page shows them as short sentences. They are plain functions of the data frames, so
the numbers can be tested and are the same wherever they are shown.
"""
from __future__ import annotations

from typing import Any

import pandas as pd

from tools import data_loader as dl
from tools.environment import PROD

GAP_STATES = ["Gap", "Partial"]
IN_SCOPE_STATES = ["Implemented", "Partial", "Gap"]


def _share(part: float, whole: float) -> str:
    return "0%" if not whole else f"{100 * part / whole:.0f}%"


def _short(text: Any, limit: int = 110) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[:limit].rstrip() + "…"


# ------------------------------------------------------------------------ MBSS ----
def mbss_numbers(mbss: pd.DataFrame, devices: pd.DataFrame) -> dict[str, Any]:
    """Headline numbers for the failed MBSS checks in scope."""
    servers = int(mbss["Device Name"].nunique())
    in_scope = int(devices["Device Name"].nunique()) if not devices.empty else servers
    days = mbss["Days Failing"].dropna() if "Days Failing" in mbss else pd.Series(dtype=float)
    return {
        "failed": len(mbss),
        "critical": int((mbss["Criticality"] == "Critical").sum()),
        "high": int((mbss["Criticality"] == "High").sum()),
        "servers": servers,
        "servers_in_scope": max(in_scope, servers),
        "controls": int(mbss["Qualys Control ID"].nunique()),
        "per_server": len(mbss) / servers if servers else 0.0,
        "median_days": float(days.median()) if len(days) else None,
        "production": int((mbss["Environment"] == PROD).sum()) if "Environment" in mbss else 0,
    }


def mbss_points(mbss: pd.DataFrame, devices: pd.DataFrame) -> list[str]:
    """Short sentences on what stands out in the failed MBSS checks."""
    if mbss.empty:
        return []
    n = mbss_numbers(mbss, devices)
    points = [
        f"{n['critical']:,} of {n['failed']:,} failed checks ({_share(n['critical'], n['failed'])}) are Critical "
        f"and {n['high']:,} are High.",
        f"{n['servers']:,} of {n['servers_in_scope']:,} servers in scope fail at least one check, "
        f"{n['per_server']:.0f} checks per server on average.",
    ]
    by_control = mbss.groupby("Control Description").agg(servers=("Device Name", "nunique"),
                                                         criticality=("Criticality", "first"))
    top = by_control.sort_values("servers", ascending=False).iloc[0]
    points.append(f"The control failing on most servers is “{_short(top.name)}”: {int(top['servers']):,} servers, "
                  f"rated {top['criticality']}.")
    critical = mbss[mbss["Criticality"] == "Critical"]
    if not critical.empty:
        by_app = critical.groupby("Applications").agg(checks=("Device Name", "size"), servers=("Device Name", "nunique"))
        worst = by_app.sort_values("checks", ascending=False).iloc[0]
        points.append(f"{worst.name} has the most critical failed checks: {int(worst['checks']):,} on "
                      f"{int(worst['servers']):,} servers.")
    if n["median_days"] is not None:
        points.append(f"Half of the failed checks have been failing for more than {n['median_days']:.0f} days.")
    if n["production"]:
        points.append(f"{n['production']:,} failed checks ({_share(n['production'], n['failed'])}) are on production servers.")
    return points


# ----------------------------------------------------------------- CS controls ----
def control_coverage(cs: pd.DataFrame) -> pd.DataFrame:
    """Per control: servers where it applies, servers that have it, gaps, and coverage (0-1).

    Coverage counts fully implemented servers over servers where the control applies; exceptions and
    servers out of scope are left out of both.
    """
    rows = []
    for control in dl.CS_CONTROLS:
        column = f"{control} State"
        if column not in cs:
            continue
        states = cs[column]
        in_scope = int(states.isin(IN_SCOPE_STATES).sum())
        if not in_scope:
            continue
        implemented = int((states == "Implemented").sum())
        rows.append({"Control": control, "in_scope": in_scope, "implemented": implemented,
                     "gaps": int(states.isin(GAP_STATES).sum()), "exceptions": int((states == "Exception").sum()),
                     "coverage": implemented / in_scope})
    return pd.DataFrame(rows, columns=["Control", "in_scope", "implemented", "gaps", "exceptions", "coverage"])


def cs_numbers(cs: pd.DataFrame) -> dict[str, Any]:
    servers = len(cs)
    with_gap = cs[cs["Gaps"] > 0]
    production = cs[cs["Environment"] == PROD] if "Environment" in cs else cs.iloc[0:0]
    return {
        "servers": servers,
        "clean": int((cs["Gaps"] == 0).sum()),
        "with_gap": len(with_gap),
        "three_or_more": int((cs["Gaps"] >= 3).sum()),
        "production": len(production),
        "production_with_gap": int((production["Gaps"] > 0).sum()) if len(production) else 0,
    }


def cs_points(cs: pd.DataFrame) -> list[str]:
    """Short sentences on what stands out in the CS control coverage."""
    if cs.empty:
        return []
    n = cs_numbers(cs)
    points = [f"{n['clean']:,} of {n['servers']:,} servers ({_share(n['clean'], n['servers'])}) have every "
              f"applicable control in place; {n['with_gap']:,} have at least one gap."]
    coverage = control_coverage(cs)
    if not coverage.empty:
        weakest = coverage.sort_values("coverage").iloc[0]
        strongest = coverage.sort_values("coverage", ascending=False).iloc[0]
        text = (f"Weakest control: {weakest['Control']} at {weakest['coverage']:.0%}, missing or partial on "
                f"{int(weakest['gaps']):,} servers.")
        if strongest["Control"] != weakest["Control"]:
            text += f" Strongest: {strongest['Control']} at {strongest['coverage']:.0%}."
        points.append(text)
    if n["three_or_more"]:
        points.append(f"{n['three_or_more']:,} servers are missing three or more controls.")
    if n["production"]:
        points.append(f"{n['production_with_gap']:,} of {n['production']:,} production servers "
                      f"({_share(n['production_with_gap'], n['production'])}) have a gap.")
    if n["with_gap"]:
        by_app = cs.groupby("Applications").agg(gaps=("Gaps", "sum"), servers=("Device Name", "nunique"))
        worst = by_app.sort_values("gaps", ascending=False).iloc[0]
        points.append(f"{worst.name} has the most gaps: {int(worst['gaps']):,} across {int(worst['servers']):,} servers.")
    exceptions = int(coverage["exceptions"].sum()) if not coverage.empty else 0
    if exceptions:
        points.append(f"{exceptions:,} approved exceptions are on record; they are not counted as gaps.")
    return points
