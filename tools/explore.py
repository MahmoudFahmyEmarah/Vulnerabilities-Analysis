"""Filter any report table by one or several values per column, the way a spreadsheet filter does.

A filter is a list of rules, one per column. Rows must pass every rule (AND) or, when asked, any
one of them (OR); inside a rule, several values or search words are alternatives (OR). What a rule
can do depends on the column:

* values   a column with a manageable number of different values: is any of / is none of a picked
           list, or contains / does not contain some text;
* list     a column whose cells hold several values, one per line (delegates, CVEs, EDR sources):
           has any of / has none of the picked values, counted per value inside the cells;
* text     long or near-unique text (scan results, descriptions, IDs): contains / does not contain;
* number   a measure: between a lowest and a highest value;
* date     between two dates.

Everything here is plain pandas, with no Streamlit, so it can be tested on its own.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from typing import Any, Iterable

import pandas as pd

VALUES, LIST, TEXT, NUMBER, DATE = "values", "list", "text", "number", "date"
IS_ANY, IS_NONE, CONTAINS, NOT_CONTAINS, BETWEEN = "is any of", "is none of", "contains", "does not contain", "is between"
HAS_ANY, HAS_NONE = "has any of", "has none of"
PICK_MODES = (IS_ANY, IS_NONE, HAS_ANY, HAS_NONE)      # conditions that take a picked list of values
MODES = {VALUES: [IS_ANY, IS_NONE, CONTAINS, NOT_CONTAINS], LIST: [HAS_ANY, HAS_NONE, CONTAINS, NOT_CONTAINS],
         TEXT: [CONTAINS, NOT_CONTAINS], NUMBER: [BETWEEN], DATE: [BETWEEN]}
BLANK = "(blank)"
EVERY, ANY = "every", "any"        # how the rules combine: a row passes every rule, or at least one

MAX_VALUES = 5000          # more different values than this: search by text instead of picking from a list
MAX_VALUE_LENGTH = 200     # longer values than this are free text, not something to pick from a list
FEW_NUMBERS = 30           # a numeric column with this few different values is a category (a score, a count)
LIST_SHARE = 0.02          # a column is a list when at least this share of its cells hold several lines
_ID_NAME = re.compile(r"\bid\b", re.IGNORECASE)
_SPLIT = re.compile(r"\s*,\s*")


@dataclass(frozen=True)
class Rule:
    """One column's condition. Only the fields its mode uses are read."""
    column: str
    mode: str
    values: tuple[str, ...] = ()        # the picked values (BLANK stands for an empty cell)
    text: str = ""                      # CONTAINS / NOT_CONTAINS: words separated by commas, any one counts
    low: Any = None                     # BETWEEN: a number or a date; None = no lower bound
    high: Any = None
    include_blank: bool = False         # BETWEEN: keep rows where the cell is empty

    def active(self) -> bool:
        """Whether the rule narrows anything (an empty rule lets every row through)."""
        if self.mode in PICK_MODES:
            return bool(self.values)
        if self.mode in (CONTAINS, NOT_CONTAINS):
            return bool(search_terms(self.text))
        return self.low is not None or self.high is not None

    def describe(self) -> str:
        if self.mode in PICK_MODES:
            shown = ", ".join(self.values[:4]) + (f" and {len(self.values) - 4} more" if len(self.values) > 4 else "")
            return f"{self.column} {self.mode} {shown}"
        if self.mode in (CONTAINS, NOT_CONTAINS):
            return f"{self.column} {self.mode} “{'” or “'.join(search_terms(self.text))}”"
        low = "the start" if self.low is None else str(self.low)
        high = "the end" if self.high is None else str(self.high)
        return f"{self.column} is between {low} and {high}" + (" or blank" if self.include_blank else "")


def search_terms(text: str | None) -> list[str]:
    return [term for term in _SPLIT.split(str(text or "").strip()) if term]


def column_kind(series: pd.Series, name: str | None = None) -> str:
    """Which kind of filter suits a column (see the module text)."""
    name = str(series.name if name is None else name)
    if pd.api.types.is_datetime64_any_dtype(series):
        return DATE
    filled = series.dropna()
    different = filled.nunique()
    if pd.api.types.is_bool_dtype(series):
        return VALUES
    if pd.api.types.is_numeric_dtype(series):
        if _ID_NAME.search(name) or different <= FEW_NUMBERS:
            return VALUES if different <= MAX_VALUES else TEXT
        return NUMBER
    text = filled.astype("string")
    if len(text) and text.str.contains("\n", regex=False).mean() >= LIST_SHARE:
        inside = items(filled).explode()
        if inside.nunique() <= MAX_VALUES and int(inside.str.len().max()) <= MAX_VALUE_LENGTH:
            return LIST
    if different > MAX_VALUES:
        return TEXT
    longest = int(text.str.len().max()) if len(text) else 0
    return TEXT if longest > MAX_VALUE_LENGTH else VALUES


def profile(frame: pd.DataFrame) -> dict[str, str]:
    """Kind of every column that holds anything (wholly empty columns are left out)."""
    return {str(column): column_kind(frame[column]) for column in frame.columns if frame[column].notna().any()}


def as_text(series: pd.Series) -> pd.Series:
    """The column as the text people see and pick: numbers without a trailing .0, empty cells as BLANK."""
    if pd.api.types.is_float_dtype(series):
        whole = series.dropna().mod(1).eq(0).all()
        text = (series.astype("Int64") if whole else series).astype("string")
    elif pd.api.types.is_datetime64_any_dtype(series):
        text = series.dt.strftime("%Y-%m-%d %H:%M").astype("string")
    else:
        text = series.astype("string").str.strip()
    return text.mask(text.eq(""), pd.NA).fillna(BLANK)


def items(series: pd.Series) -> pd.Series:
    """Each cell as the list of values inside it (one per line); an empty cell is [BLANK]."""
    def split(cell: str) -> list[str]:
        parts = [part.strip() for part in cell.split("\n")]
        return list(dict.fromkeys(part for part in parts if part)) or [BLANK]
    return as_text(series).map(split)


def _natural(value: str) -> tuple:
    """Sort key: text without regard to case, numbers inside it by size ("Server 9" before "Server 10")."""
    return tuple((0, int(part)) if part.isdigit() else (1, part.casefold()) for part in re.split(r"(\d+)", value) if part)


def value_counts(series: pd.Series, keep: Iterable[str] = (), inside: bool = False) -> dict[str, int]:
    """Every different value with how many rows hold it, in natural order, blanks last.

    ``keep`` are values to list even when no row holds them (already picked values must stay pickable).
    ``inside`` counts the values inside multi-line cells, each row once per value it holds.
    """
    counts = (items(series).explode() if inside else as_text(series)).value_counts()
    found = {str(value): int(count) for value, count in counts.items()}
    for value in keep:
        found.setdefault(str(value), 0)
    present = [value for value in found if value != BLANK]
    try:   # a column of numbers is listed by size (-1, 0.5, 1), not as text
        ordered = sorted(present, key=float)
    except ValueError:
        ordered = sorted(present, key=_natural)
    if BLANK in found:
        ordered.append(BLANK)
    return {value: found[value] for value in ordered}


def _days(values: pd.Series) -> pd.Series:
    return pd.to_datetime(values, errors="coerce").dt.normalize()


def rule_mask(frame: pd.DataFrame, rule: Rule) -> pd.Series:
    """True for the rows of ``frame`` that pass one rule (all rows when the rule is not active)."""
    everything = pd.Series(True, index=frame.index)
    if rule.column not in frame.columns or not rule.active():
        return everything
    column = frame[rule.column]
    if rule.mode in (IS_ANY, IS_NONE):
        held = as_text(column).isin(set(rule.values))
        return held if rule.mode == IS_ANY else ~held
    if rule.mode in (HAS_ANY, HAS_NONE):
        inside = items(column).explode()
        held = inside.isin(set(rule.values)).groupby(level=0).any().reindex(frame.index, fill_value=False)
        return held if rule.mode == HAS_ANY else ~held
    if rule.mode in (CONTAINS, NOT_CONTAINS):
        text = as_text(column)
        found = pd.Series(False, index=frame.index)
        for term in search_terms(rule.text):
            found |= text.str.contains(term, case=False, regex=False)
        found &= text.ne(BLANK)
        return found if rule.mode == CONTAINS else ~found
    if pd.api.types.is_datetime64_any_dtype(column):
        values = _days(column)
        low = None if rule.low is None else pd.Timestamp(rule.low).normalize()
        high = None if rule.high is None else pd.Timestamp(rule.high).normalize()
    else:
        values = pd.to_numeric(column, errors="coerce")
        low, high = rule.low, rule.high
    inside = values.notna()
    if low is not None:
        inside &= values >= low
    if high is not None:
        inside &= values <= high
    return inside | (values.isna() if rule.include_blank else False)


def apply(frame: pd.DataFrame, rules: Iterable[Rule], skip: str | None = None, match: str = EVERY) -> pd.Series:
    """True for the rows that pass every rule, or with ``match=ANY`` at least one rule that is in use
    (rules that are not in use never narrow anything). ``skip`` leaves one column's rule out, which is how
    the list of values offered for that column is narrowed by the other columns only."""
    rules = [rule for rule in rules if rule.column != skip]
    if match == ANY:
        active = [rule for rule in rules if rule.active() and rule.column in frame.columns]
        if not active:
            return pd.Series(True, index=frame.index)
        mask = pd.Series(False, index=frame.index)
        for rule in active:
            mask |= rule_mask(frame, rule)
        return mask
    mask = pd.Series(True, index=frame.index)
    for rule in rules:
        mask &= rule_mask(frame, rule)
    return mask


def count_by(frame: pd.DataFrame, columns: list[str]) -> pd.DataFrame:
    """Rows and servers per value (or per pair of values) of the chosen columns, largest first."""
    keys = {column: as_text(frame[column]) for column in columns}
    grouped = frame.assign(**keys).groupby(columns, sort=False, dropna=False)
    table = grouped.size().rename("Rows").to_frame()
    if "Device Name" in frame.columns and "Device Name" not in columns:
        table["Servers"] = grouped["Device Name"].nunique()
    table = table.reset_index().sort_values("Rows", ascending=False, kind="stable")
    table["Share of rows"] = (table["Rows"] / max(1, len(frame))).round(4)
    return table.reset_index(drop=True)


def bounds(series: pd.Series) -> tuple[Any, Any]:
    """Lowest and highest value of a number or date column (None, None when it is empty)."""
    if pd.api.types.is_datetime64_any_dtype(series):
        values = series.dropna()
        return (values.min().date(), values.max().date()) if len(values) else (None, None)
    values = pd.to_numeric(series, errors="coerce").dropna()
    return (values.min().item(), values.max().item()) if len(values) else (None, None)


def to_date(value: Any) -> date | None:
    return None if value is None or pd.isna(value) else pd.Timestamp(value).date()
