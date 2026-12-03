"""The Explore data page's filter rules: column kinds, multi-value filters, text search, ranges, counts."""
from __future__ import annotations

import datetime

import pandas as pd

from tools import explore
from tools.explore import BETWEEN, BLANK, CONTAINS, HAS_ANY, HAS_NONE, IS_ANY, IS_NONE, NOT_CONTAINS, Rule

FRAME = pd.DataFrame({
    "Applications": ["CEM Kafka Prod", "CEM Kafka Prod", "R-Studio", "Cache-DB", "Cache-DB", None],
    "Device Name": ["s1", "s2", "s3", "s4", "s4", "s5"],
    "Severity": ["High", "Medium", "Low", "High", "Medium", "Low"],
    "Title": ["Red Hat Update for kernel", "Apache Log4j Remote Code Execution", "Red Hat Update for curl",
              "OpenSSH Multiple Vulnerabilities", "Apache Tomcat 10 Authentication Bypass", "SSL Certificate - Expired"],
    "Ageing in Days": [10, 40, 400, 5, 90, 31],
    "Qualys ID": [1001, 1002, 1003, 1004, 1005, 1006],
    "Port Number": [None, "8,443", None, "22", "8,443", "443"],
    "Score": [1.0, -1.0, None, 0.5, 1.0, None],
    "Date First Found": pd.to_datetime(["2026-01-05 10:00", "2026-03-01", "2025-06-15", "2026-11-01", "2026-08-20", None],
                                       format="ISO8601"),
    "Results": ["x" * 300, "short", "y" * 250, "path /opt/app/log4j.jar", "z", None],
})


def rows(*rules: Rule) -> list[str]:
    return FRAME.loc[explore.apply(FRAME, rules), "Device Name"].tolist()


# ---- which filter suits a column -------------------------------------------------------------------
def test_column_kinds():
    kinds = explore.profile(FRAME)
    assert kinds["Severity"] == explore.VALUES and kinds["Applications"] == explore.VALUES
    assert kinds["Ageing in Days"] == explore.VALUES          # only six different numbers here: a category
    assert kinds["Qualys ID"] == explore.VALUES               # an identifier is picked or searched, never ranged
    assert kinds["Date First Found"] == explore.DATE
    assert kinds["Results"] == explore.TEXT                   # long text is searched, not picked from a list
    many = pd.Series(range(500), name="Ageing in Days")
    assert explore.column_kind(many) == explore.NUMBER
    assert explore.column_kind(pd.Series(range(500), name="Scan Result ID")) == explore.VALUES
    assert explore.column_kind(pd.Series([f"id-{n}" for n in range(explore.MAX_VALUES + 1)])) == explore.TEXT
    assert "Empty" not in explore.profile(FRAME.assign(Empty=None))   # wholly empty columns are not offered


# ---- picking several values ---------------------------------------------------------------------------
def test_several_values_in_one_column_are_alternatives():
    assert rows(Rule("Severity", IS_ANY, values=("High", "Low"))) == ["s1", "s3", "s4", "s5"]
    assert rows(Rule("Severity", IS_NONE, values=("High", "Low"))) == ["s2", "s4"]


def test_several_columns_must_all_match():
    assert rows(Rule("Severity", IS_ANY, values=("High", "Medium")),
                Rule("Applications", IS_ANY, values=("Cache-DB", "R-Studio"))) == ["s4", "s4"]


def test_blank_cells_can_be_picked_or_excluded():
    assert rows(Rule("Applications", IS_ANY, values=(BLANK,))) == ["s5"]
    assert rows(Rule("Applications", IS_NONE, values=(BLANK, "Cache-DB"))) == ["s1", "s2", "s3"]
    assert rows(Rule("Port Number", IS_ANY, values=("8,443", BLANK))) == ["s1", "s2", "s3", "s4"]


def test_numbers_are_picked_as_people_read_them():
    assert list(explore.value_counts(FRAME["Score"])) == ["-1.0", "0.5", "1.0", BLANK]     # by size, not as text
    assert list(explore.value_counts(pd.Series([10.0, 2.0, None]))) == ["2", "10", BLANK]   # whole numbers lose the .0
    assert rows(Rule("Qualys ID", IS_ANY, values=("1002", "1005"))) == ["s2", "s4"]


def test_an_empty_rule_lets_everything_through():
    assert rows(Rule("Severity", IS_ANY)) == FRAME["Device Name"].tolist()
    assert not Rule("Title", CONTAINS, text=" , ").active()
    assert rows(Rule("No such column", IS_ANY, values=("x",))) == FRAME["Device Name"].tolist()


# ---- text search --------------------------------------------------------------------------------------
def test_contains_takes_several_words_and_ignores_case():
    assert rows(Rule("Title", CONTAINS, text="apache, OPENSSH")) == ["s2", "s4", "s4"]
    assert rows(Rule("Title", NOT_CONTAINS, text="red hat, apache")) == ["s4", "s5"]


def test_search_text_is_never_a_pattern_and_blank_never_contains():
    assert rows(Rule("Title", CONTAINS, text=".*")) == []
    assert rows(Rule("Results", CONTAINS, text="(")) == []
    assert rows(Rule("Results", CONTAINS, text="blank")) == []           # an empty cell does not "contain" (blank)
    assert "s5" in rows(Rule("Results", NOT_CONTAINS, text="log4j"))


# ---- ranges ----------------------------------------------------------------------------------------------
def test_number_and_date_ranges_are_inclusive():
    assert rows(Rule("Ageing in Days", BETWEEN, low=31, high=90)) == ["s2", "s4", "s5"]
    assert rows(Rule("Ageing in Days", BETWEEN, low=91)) == ["s3"]
    first, last = datetime.date(2026, 1, 5), datetime.date(2026, 8, 20)
    assert rows(Rule("Date First Found", BETWEEN, low=first, high=last)) == ["s1", "s2", "s4"]
    assert rows(Rule("Date First Found", BETWEEN, low=first, high=last, include_blank=True)) == ["s1", "s2", "s4", "s5"]
    assert explore.bounds(FRAME["Ageing in Days"]) == (5, 400)
    assert explore.bounds(FRAME["Date First Found"]) == (datetime.date(2025, 6, 15), datetime.date(2026, 11, 1))


# ---- the values offered follow the other filters ------------------------------------------------------------
def test_values_offered_for_a_column_follow_the_other_columns_filters():
    rules = [Rule("Applications", IS_ANY, values=("Cache-DB",)), Rule("Severity", IS_ANY, values=("Low",))]
    others = FRAME[explore.apply(FRAME, rules, skip="Severity")]
    assert explore.value_counts(others["Severity"], keep=("Low",)) == {"High": 1, "Low": 0, "Medium": 1}


def test_values_are_listed_in_natural_order_with_blanks_last():
    series = pd.Series(["Server 10", "server 9", None, "Server 2", "server 9"])
    assert explore.value_counts(series) == {"Server 2": 1, "server 9": 2, "Server 10": 1, BLANK: 1}


# ---- counting ------------------------------------------------------------------------------------------------
def test_count_by_one_and_two_columns():
    by_app = explore.count_by(FRAME, ["Applications"]).set_index("Applications")
    assert by_app.loc["CEM Kafka Prod", ["Rows", "Servers"]].tolist() == [2, 2]
    assert by_app.loc["Cache-DB", ["Rows", "Servers"]].tolist() == [2, 1]
    assert by_app.loc[BLANK, "Rows"] == 1 and by_app["Rows"].sum() == len(FRAME)
    pairs = explore.count_by(FRAME, ["Applications", "Severity"])
    assert len(pairs) == 6 and pairs["Share of rows"].sum().round(2) == 1.0


def test_rules_describe_themselves_for_the_page():
    assert Rule("Severity", IS_ANY, values=("High", "Low")).describe() == "Severity is any of High, Low"
    assert "and 2 more" in Rule("Title", IS_NONE, values=tuple("abcdef")).describe()
    assert Rule("Title", CONTAINS, text="log4j, kernel").describe() == "Title contains “log4j” or “kernel”"
    assert Rule("Ageing in Days", BETWEEN, low=30).describe() == "Ageing in Days is between 30 and the end"


# ---- cells that hold several values ------------------------------------------------------------------------
LISTS = pd.DataFrame({
    "Device Name": ["s1", "s2", "s3", "s4"],
    "EDR Source": ["XDR\nfidelis", "fidelis", None, "XDR\n fireye \nXDR"],
    "Application Delegate": ["a.one, Person One\nb.two, Person Two", "b.two, Person Two", "c.three, Person Three", None],
})


def listed(*rules: Rule) -> list[str]:
    return LISTS.loc[explore.apply(LISTS, rules), "Device Name"].tolist()


def test_a_column_of_multi_line_cells_is_a_list_and_offers_the_values_inside():
    assert explore.column_kind(LISTS["EDR Source"]) == explore.LIST
    assert explore.MODES[explore.LIST][0] == HAS_ANY
    assert explore.value_counts(LISTS["EDR Source"], inside=True) == {"fidelis": 2, "fireye": 1, "XDR": 2, BLANK: 1}
    assert explore.column_kind(LISTS["Device Name"]) == explore.VALUES      # one value per cell stays a plain column


def test_picking_values_inside_cells():
    assert listed(Rule("EDR Source", HAS_ANY, values=("fidelis",))) == ["s1", "s2"]
    assert listed(Rule("EDR Source", HAS_ANY, values=("fireye", BLANK))) == ["s3", "s4"]
    assert listed(Rule("EDR Source", HAS_NONE, values=("XDR",))) == ["s2", "s3"]
    assert listed(Rule("Application Delegate", HAS_ANY, values=("b.two, Person Two",))) == ["s1", "s2"]
    assert Rule("EDR Source", HAS_ANY, values=("XDR", "fidelis")).describe() == "EDR Source has any of XDR, fidelis"
