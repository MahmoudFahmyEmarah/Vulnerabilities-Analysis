"""An application's own server list as the source of truth, editing it, and the Server reboot column."""
from __future__ import annotations

import types

import pandas as pd
import pytest

from tools import app_inventory, reboot
from tools.environment import DEV, PROD
from ui import app_scope, components, state

APP, OTHER = "Cache-DB", "Payroll"
BUCKET = app_inventory.not_listed(APP)
# what the reports say: two servers of the application, two of another one
REPORTS = {"10.0.1.1": APP, "10.0.1.2": APP, "10.0.5.5": OTHER, "10.0.5.6": OTHER}


def _servers(*addresses: str, environment: str = "") -> pd.DataFrame:
    return pd.DataFrame({"IP": list(addresses), "Host name": "", "Environment": environment, "Role": ""})


@pytest.fixture()
def path(tmp_path):
    return tmp_path / "application_inventories.csv"


# ---- the rule ---------------------------------------------------------------------------------------------------
def test_an_inventory_changes_nothing_until_it_is_the_source_of_truth(path):
    app_inventory.save(APP, _servers("10.0.1.1", "10.0.5.5"), "admin", confirmed=True, path=path)
    stored = app_inventory.load(path)
    assert app_inventory.truth_applications(stored) == [] and not app_inventory.is_truth(APP, stored)
    assert not app_inventory.truth(stored, REPORTS)
    assert app_inventory.summary(stored).set_index("Application").loc[APP, app_inventory.TRUTH] == "No"


def test_the_source_of_truth_moves_servers_in_and_out(path):
    app_inventory.save(APP, _servers("10.0.1.1", "10.0.5.5", "10.0.9.9", environment=DEV), "admin", confirmed=True,
                       path=path)
    assert app_inventory.set_truth(APP, True, "the.admin", path=path) == 3
    stored = app_inventory.load(path)
    assert app_inventory.truth_applications(stored) == [APP]
    assert app_inventory.summary(stored).set_index("Application").loc[APP, app_inventory.TRUTH] == "Yes"
    truth = app_inventory.truth(stored, REPORTS)
    # 10.0.5.5 moves in from the other application; 10.0.1.2 is not in the list and leaves; the rest stays
    assert truth.moves == {"10.0.5.5": APP, "10.0.1.2": BUCKET}
    assert truth.environments == {"10.0.1.1": DEV, "10.0.5.5": DEV}       # 10.0.9.9 is in no report
    assert truth.applications == [APP] and bool(truth)

    assert app_inventory.set_truth(APP, False, "the.admin", path=path) == 3
    assert not app_inventory.truth(app_inventory.load(path), REPORTS)


def test_a_server_of_another_application_moves_only_on_a_confirmed_row(path):
    app_inventory.save(APP, _servers("10.0.1.1", "10.0.1.2"), "admin", confirmed=True, path=path)
    app_inventory.set_truth(APP, True, "the.admin", path=path)
    # the owner, limited to the application, adds a server the reports give another application: it waits
    waiting = app_inventory.needs_confirmation(_servers("10.0.1.1", "10.0.1.2", "10.0.5.5"), REPORTS, {APP})
    assert waiting == {"10.0.5.5"}
    app_inventory.save(APP, _servers("10.0.1.1", "10.0.1.2", "10.0.5.5"), "owner.one", waiting, path=path)
    stored = app_inventory.load(path)
    assert app_inventory.is_truth(APP, stored)                              # a new list keeps the setting
    assert app_inventory.truth(stored, REPORTS).moves == {}                 # nothing moves while it waits
    kept = stored.set_index("IP")
    assert kept.loc["10.0.1.1", "Confirmed by"] == "admin"                  # an earlier confirmation stays
    app_inventory.confirm(APP, ["10.0.5.5"], "the.admin", path=path)
    assert app_inventory.truth(app_inventory.load(path), REPORTS).moves == {"10.0.5.5": APP}


def test_an_unconfirmed_active_row_does_not_move_a_server_either(path):
    # a user who may see both applications lists the other one's server: active, but nobody confirmed it
    app_inventory.save(APP, _servers("10.0.1.1", "10.0.1.2", "10.0.5.5"), "owner.both", path=path)
    stored = app_inventory.load(path).assign(**{app_inventory.TRUTH: app_inventory.YES})   # as if set by hand
    assert app_inventory.truth(stored, REPORTS).moves == {}
    # switching it on is the admin's statement that the list is right
    app_inventory.set_truth(APP, True, "the.admin", path=path)
    stored = app_inventory.load(path)
    assert set(stored["Confirmed by"]) == {"the.admin"}
    assert app_inventory.truth(stored, REPORTS).moves == {"10.0.5.5": APP}


def test_switching_on_needs_a_list_that_counts(path):
    with pytest.raises(app_inventory.InventoryError):
        app_inventory.set_truth(APP, True, "the.admin", path=path)
    app_inventory.save(APP, _servers("10.0.5.5"), "owner.one", waiting={"10.0.5.5"}, path=path)
    with pytest.raises(app_inventory.InventoryError):                       # only a waiting row
        app_inventory.set_truth(APP, True, "the.admin", path=path)
    assert not app_inventory.truth(app_inventory.load(path), REPORTS)       # and nobody is moved out


def test_two_lists_that_name_one_server(path):
    app_inventory.save(APP, _servers("10.0.1.1", "10.0.5.5"), "admin", confirmed=True, path=path)
    app_inventory.save(OTHER, _servers("10.0.5.5", "10.0.5.6", "10.0.1.2"), "admin", confirmed=True, path=path)
    app_inventory.set_truth(APP, True, "the.admin", path=path)
    app_inventory.set_truth(OTHER, True, "the.admin", path=path)
    moves = app_inventory.truth(app_inventory.load(path), REPORTS).moves
    assert moves == {"10.0.5.5": APP, "10.0.1.2": OTHER}                    # the first application by name gets 10.0.5.5


def test_relabel_keeps_the_reports_own_label():
    frame = pd.DataFrame({"Device Name": ["10.0.1.1", "10.0.1.2", "10.0.5.5"], "Applications": [APP, APP, OTHER]})
    out = app_inventory.relabel(frame, {"10.0.5.5": APP, "10.0.1.2": BUCKET})
    assert out["Applications"].tolist() == [APP, BUCKET, APP]
    assert out["Report Application"].tolist() == [APP, APP, OTHER]
    assert frame["Applications"].tolist() == [APP, APP, OTHER]              # the input is untouched
    assert app_inventory.relabel(frame, {}) is frame and app_inventory.relabel(frame, {"10.9.9.9": APP}) is frame
    # a label the AI inventory already replaced stays the report's own
    named = frame.assign(**{"Report Application": ["raw-1", "raw-2", "raw-3"]})
    assert app_inventory.relabel(named, {"10.0.5.5": APP})["Report Application"].tolist() == ["raw-1", "raw-2", "raw-3"]


def test_the_lists_environment_wins_for_its_servers():
    resolved = pd.DataFrame({"Device Name": ["10.0.1.1", "10.0.1.2"], "Environment": [PROD, PROD],
                             "Env Source": ["Assumed", "Server list"]})
    out = app_inventory.with_environments(resolved, {"10.0.1.1": DEV})
    assert out["Environment"].tolist() == [DEV, PROD] and out["Env Source"].tolist() == [app_inventory.SOURCE, "Server list"]
    assert app_inventory.with_environments(resolved, {}) is resolved


def test_a_stored_file_without_the_new_column_still_loads(path):
    old = pd.DataFrame([{"Application": APP, "IP": "10.0.1.1", "Host name": "", "Environment": "", "Role": "",
                         "Status": app_inventory.ACTIVE, "Uploaded by": "admin", "Uploaded at": "x", "Confirmed by": ""}])
    old.to_csv(path, index=False, encoding="utf-8-sig")
    stored = app_inventory.load(path)
    assert stored.columns.tolist() == app_inventory.COLUMNS and stored[app_inventory.TRUTH].tolist() == [""]


# ---- editing the list on the page ---------------------------------------------------------------------------------
def test_edited_rows_are_cleaned_like_an_upload():
    edited = pd.DataFrame({"IP": [" 10.0.1.1 ", "10.0.1.2", None, ""], "Host name": ["a", None, None, ""],
                           "Environment": ["prod", None, None, ""], "Role": [None, "db", None, ""]})
    servers, notes = app_inventory.clean_rows(edited)
    assert servers["IP"].tolist() == ["10.0.1.1", "10.0.1.2"] and servers["Environment"].tolist() == [PROD, ""]
    assert notes == []
    assert app_inventory.invalid_addresses(["10.0.1.1", "", "10.0.1", "server-1", None]) == ["10.0.1", "server-1", "None"]
    with pytest.raises(app_inventory.InventoryError):
        app_inventory.clean_rows(pd.DataFrame({"IP": ["", None]}))


def test_an_edit_keeps_the_rows_that_wait_for_an_admin(path):
    app_inventory.save(APP, _servers("10.0.1.1", "10.0.5.5"), "owner.one", waiting={"10.0.5.5"}, path=path)
    # the page shows the owner only the active row; the owner adds a server and saves
    app_inventory.save(APP, _servers("10.0.1.1", "10.0.1.2"), "owner.one", path=path, keep_waiting=True)
    rows = app_inventory.load(path).set_index("IP")
    assert rows.index.tolist() == ["10.0.1.1", "10.0.1.2", "10.0.5.5"]
    assert rows.loc["10.0.5.5", "Status"] == app_inventory.WAITING
    app_inventory.save(APP, _servers("10.0.1.1"), "owner.one", path=path)   # a replacement drops them
    assert app_inventory.load(path)["IP"].tolist() == ["10.0.1.1"]


# ---- the pages that work on one application -------------------------------------------------------------------------
def test_one_application_pages_take_the_list_when_it_is_the_source_of_truth(tmp_path, monkeypatch):
    file = tmp_path / "inventory.csv"
    app_inventory.save(APP, _servers("10.0.1.1", "10.0.5.5"), "admin", confirmed=True, path=file)
    app_inventory.set_truth(APP, True, "the.admin", path=file)
    # the data as every page gets it: already filed by the list
    base = pd.DataFrame({"Device Name": list(REPORTS), "Applications": list(REPORTS.values()), "Title": "t",
                         "Environment": PROD, "Env Source": "Server list"})
    vulns = app_inventory.relabel(base, app_inventory.truth(app_inventory.load(file), REPORTS).moves)
    devices = vulns.drop(columns="Title").assign(Platform="P")
    empty = pd.DataFrame()
    data = types.SimpleNamespace(vulns=vulns, mbss=empty, cs=empty, devices=devices, report_labels=REPORTS)
    monkeypatch.setattr(app_inventory, "inventory_file", lambda: file)
    monkeypatch.setattr(app_scope.state, "filtered", lambda _data: (vulns, empty, empty, devices))
    monkeypatch.setattr(app_scope.state, "everything", lambda: data)
    monkeypatch.setattr(app_scope.account, "access", lambda: None)
    monkeypatch.setattr(app_scope, "st", types.SimpleNamespace(session_state={}))

    assert app_scope.is_truth(APP) and app_scope.remembered(APP) == app_scope.INVENTORY
    chosen = app_scope.scope(data, APP, app_scope.REPORT)                   # the choice is not the page's any more
    assert chosen.truth and chosen.source == app_scope.INVENTORY
    assert set(chosen.vulns["Device Name"]) == {"10.0.1.1", "10.0.5.5"}
    # compared with what the reports themselves say, not with the refiled data
    assert chosen.comparison == {"both": ["10.0.1.1"], "inventory_only": ["10.0.5.5"], "report_only": ["10.0.1.2"]}
    assert set(vulns.loc[vulns["Applications"] == BUCKET, "Device Name"]) == {"10.0.1.2"}
    assert app_scope.report_applications(data) == REPORTS


def test_labels_come_from_the_first_report_that_lists_a_server():
    first = pd.DataFrame({"Device Name": ["10.0.1.1", "10.0.1.1", None], "Applications": [APP, APP, APP]})
    second = pd.DataFrame({"Device Name": ["10.0.1.1", "10.0.5.5"], "Applications": [OTHER, OTHER]})
    assert state._labels([first, pd.DataFrame(), second]) == {"10.0.1.1": APP, "10.0.5.5": OTHER}


# ---- the Server reboot column -------------------------------------------------------------------------------------
def test_server_reboot_counts_every_report():
    vulns = pd.DataFrame({"Device Name": ["10.0.1.1", "10.0.1.2"], reboot.REBOOT: [reboot.YES, reboot.NO],
                          reboot.REASON: ["Kernel update: x", ""]})
    mbss = pd.DataFrame({"Device Name": ["10.0.1.3", "10.0.1.2"], reboot.REBOOT: [reboot.YES, reboot.NO],
                         reboot.REASON: ["Separate partition (/tmp)", ""]})
    cs = pd.DataFrame({"Device Name": ["10.0.1.4", "10.0.1.2"], "Supported OS State": ["Gap", "Implemented"]})
    needing = reboot.servers_needing_reboot(vulns, mbss, cs)
    assert needing == {"10.0.1.1", "10.0.1.3", "10.0.1.4"}
    assert needing == set(reboot.server_flags(vulns, mbss, cs=cs)["Device Name"])
    assert reboot.servers_needing_reboot(pd.DataFrame(), pd.DataFrame(), None) == set()


def test_the_server_reboot_column_sits_beside_reboot():
    rows = pd.DataFrame({"Device Name": ["10.0.1.1", "10.0.1.2"], "Title": ["a", "b"],
                         reboot.REBOOT: [reboot.NO, reboot.NO], "Severity": ["High", "Low"]})
    out = components.flag_server_reboot(rows, {"10.0.1.1"})
    assert out.columns.tolist() == ["Device Name", "Title", reboot.REBOOT, components.SERVER_REBOOT, "Severity"]
    assert out[components.SERVER_REBOOT].tolist() == [reboot.YES, reboot.NO]
    again = components.flag_server_reboot(out, set())                       # asked twice: still one column
    assert again.columns.tolist() == out.columns.tolist() and set(again[components.SERVER_REBOOT]) == {reboot.NO}
    servers = components.flag_server_reboot(pd.DataFrame({"Server": ["10.0.1.1"]}), {"10.0.1.1"}, server="Server")
    assert servers.columns.tolist() == ["Server", components.SERVER_REBOOT]
    assert components.flag_server_reboot(pd.DataFrame({"x": [1]}), set()).columns.tolist() == ["x"]


# ---- the editable table on the Application view page ---------------------------------------------------------------
class _Rerun(Exception):
    """Stands in for st.rerun(), which ends the run."""


class _Page:
    """The few Streamlit calls the list editor makes; ``edit`` plays the user changing the table."""

    def __init__(self, edit, clicks=("Save the changes",)):
        self.session_state, self.edit, self.clicks, self.said = {}, edit, set(clicks), []
        self.column_config = types.SimpleNamespace(TextColumn=lambda **_: None, SelectboxColumn=lambda **_: None)

    def data_editor(self, shown, **_):
        return self.edit(shown.copy())

    def dataframe(self, *_, **__):
        self.said.append("read-only table")

    def caption(self, text, **_):
        self.said.append(text)

    def error(self, text, **_):
        self.said.append("ERROR " + text)

    def warning(self, text, **_):
        self.said.append("WAITING " + text)

    def columns(self, spec):
        return [self] * len(spec)

    def button(self, label, **_):
        return label in self.clicks

    def rerun(self):
        raise _Rerun


@pytest.fixture()
def editor(tmp_path, monkeypatch):
    from ui.views import application

    file = tmp_path / "inventory.csv"
    viewer = {"access": None}
    monkeypatch.setattr(app_inventory, "inventory_file", lambda: file)
    monkeypatch.setattr(application.account, "name", lambda: "owner.one")
    monkeypatch.setattr(application.account, "access", lambda: viewer["access"])
    monkeypatch.setattr(application.auth, "audit", lambda *_, **__: None)
    monkeypatch.setattr(application.state, "everything", lambda: types.SimpleNamespace(report_labels=REPORTS))

    def run(edit, truth=False, clicks=("Save the changes",)):
        stored = app_inventory.servers_of(APP, active_only=False)
        listed = stored[stored["Status"] == app_inventory.ACTIVE]
        chosen = types.SimpleNamespace(listed=listed, truth=truth)
        listing = listed.assign(**{app_scope.LISTED_IN: "Report and inventory"})
        page = _Page(edit, clicks)
        monkeypatch.setattr(application, "st", page)
        try:
            application._edit_list(APP, chosen, stored, listing)
        except _Rerun:
            page.said.append("saved and rerun")
        return page

    return types.SimpleNamespace(run=run, viewer=viewer, file=file)


def test_the_list_editor_saves_only_a_real_change(editor):
    app_inventory.save(APP, _servers("10.0.1.1", "10.0.1.2"), "admin", confirmed=True)
    untouched = editor.run(lambda table: table)
    assert "saved and rerun" not in untouched.said and untouched.said[-1].startswith("Edit a cell")
    assert editor.run(lambda table: pd.concat([table, pd.DataFrame([{"IP": None}])], ignore_index=True)).said[-1] \
        .startswith("Edit a cell")                                           # an empty new row is no change

    def add_and_remove(table):
        table = table[table["IP"] != "10.0.1.2"]
        return pd.concat([table, pd.DataFrame([{"IP": " 10.0.9.9 ", "Environment": "Development"}])], ignore_index=True)

    page = editor.run(add_and_remove)
    assert "saved and rerun" in page.said and page.session_state["a_inventory_rev"] == 1
    assert "1 server(s) added, 1 removed" in page.session_state["a_inventory_message"]
    rows = app_inventory.load(editor.file).set_index("IP")
    assert rows.index.tolist() == ["10.0.1.1", "10.0.9.9"] and rows.loc["10.0.9.9", "Environment"] == DEV
    assert rows.loc["10.0.1.1", "Confirmed by"] == "admin" and rows.loc["10.0.9.9", "Uploaded by"] == "owner.one"

    looked = editor.run(add_and_remove, clicks=())                           # edited, not saved yet
    assert any(text.startswith("Not saved yet") for text in looked.said) and "saved and rerun" not in looked.said


def test_the_list_editor_refuses_a_wrong_address_and_an_empty_list(editor):
    app_inventory.save(APP, _servers("10.0.1.1"), "admin", confirmed=True)
    wrong = editor.run(lambda table: table.assign(IP="10.0.1"))
    assert wrong.said == ["ERROR Not a valid IPv4 address: 10.0.1"]
    emptied = editor.run(lambda table: table.iloc[0:0])
    assert emptied.said[0].startswith("ERROR") and "Remove the inventory" in emptied.said[0]
    assert app_inventory.load(editor.file)["IP"].tolist() == ["10.0.1.1"]


def test_an_owner_adding_another_applications_server_to_a_source_of_truth_list_waits(editor):
    app_inventory.save(APP, _servers("10.0.1.1", "10.0.1.2"), "admin", confirmed=True)
    app_inventory.set_truth(APP, True, "the.admin")
    editor.viewer["access"] = {"applications": frozenset({APP, OTHER}), "groups": ["both"]}   # may see both
    page = editor.run(lambda table: pd.concat([table, pd.DataFrame([{"IP": "10.0.5.5"}])], ignore_index=True), truth=True)
    assert any(text.startswith("WAITING 1 of these servers") for text in page.said) and "saved and rerun" in page.said
    stored = app_inventory.load(editor.file)
    assert stored.set_index("IP").loc["10.0.5.5", "Status"] == app_inventory.WAITING
    assert app_inventory.truth(stored, REPORTS).moves == {}                  # nothing moved until an admin confirms
    # without the source of truth the same user may add it at once (it only counts for people who see both)
    app_inventory.set_truth(APP, False, "the.admin")
    editor.run(lambda table: pd.concat([table, pd.DataFrame([{"IP": "10.0.5.6"}])], ignore_index=True))
    assert app_inventory.load(editor.file).set_index("IP").loc["10.0.5.6", "Status"] == app_inventory.ACTIVE


def test_a_user_who_cannot_see_every_row_cannot_edit_the_list(editor):
    app_inventory.save(APP, _servers("10.0.1.1", "10.0.5.5"), "owner.both")
    from ui.views import application
    stored = app_inventory.servers_of(APP, active_only=False)
    seen = stored[stored["IP"] == "10.0.1.1"]                                 # the other row does not count for this user
    page = _Page(lambda table: table)
    application.st = page
    application._edit_list(APP, types.SimpleNamespace(listed=seen, truth=False), stored,
                           seen.assign(**{app_scope.LISTED_IN: "Report and inventory"}))
    assert page.said[0] == "read-only table" and "cannot be edited here" in page.said[1]
