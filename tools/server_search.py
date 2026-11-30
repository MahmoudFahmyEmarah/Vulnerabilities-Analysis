"""Find servers by IP address or host name in any of the report tables.

A query holds one or more terms separated by commas, spaces or semicolons; a row matches when
any term matches its server:

* a complete address ("10.9.2.221") matches that server only, never "10.9.2.2210" or "110.9.2.221";
* the start of an address ("10.9.2." or "10.9") matches every server whose address starts with it;
* anything else ("kts", "sas-prod") is looked for inside the host name and the address.
"""
from __future__ import annotations

import re

import pandas as pd

_SPLIT = re.compile(r"[,;\s]+")
_FULL_IP = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_PARTIAL_IP = re.compile(r"^[\d.]+$")


def terms(query: str | None) -> list[str]:
    return [term for term in _SPLIT.split(str(query or "").strip()) if term]


def mask(frame: pd.DataFrame, query: str | None, hostnames: dict[str, str] | None = None) -> pd.Series:
    """True for the rows of ``frame`` whose server matches ``query`` (every row when the query is empty).

    The address is read from "Device Name". Host names come from the frame's "Host Name" column when
    it has one, and from ``hostnames`` (address -> host name) otherwise.
    """
    wanted = terms(query)
    if not wanted or frame.empty or "Device Name" not in frame:
        return pd.Series(True, index=frame.index)
    address = frame["Device Name"].astype("string").fillna("").str.strip()
    host = address.map(hostnames or {}).astype("string")
    if "Host Name" in frame:
        host = frame["Host Name"].astype("string").fillna(host)
    host = host.fillna("")

    found = pd.Series(False, index=frame.index)
    for term in wanted:
        if _FULL_IP.match(term):
            found |= address.eq(term)
        elif _PARTIAL_IP.match(term):
            found |= address.str.startswith(term)
        else:
            found |= (host.str.contains(term, case=False, regex=False)
                      | address.str.contains(term, case=False, regex=False))
    return found
