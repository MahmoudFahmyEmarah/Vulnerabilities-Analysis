"""Application groups and per-user access: who may see which applications."""
from __future__ import annotations

import json

import pandas as pd
import pytest

import settings
from tools import auth, groups


@pytest.fixture(autouse=True)
def stores(monkeypatch, tmp_path):
    """Accounts, groups and the audit log in a temporary folder; fast hashing."""
    monkeypatch.setattr(auth, "users_file", lambda: tmp_path / "users.json")
    monkeypatch.setattr(groups, "groups_file", lambda: tmp_path / "app_groups.json")
    monkeypatch.setattr(settings, "LOG_DIR", tmp_path)
    monkeypatch.setattr(auth, "AUDIT_FILE", tmp_path / "auth.jsonl")
    monkeypatch.setattr(auth, "_ROUNDS", 1000)
    monkeypatch.setattr(auth, "_failures", {})
    return tmp_path


PASSWORD = "a long test password"


def test_a_group_is_named_saved_and_listed():
    assert groups.save_group("  Kafka   team ", ["KAFKA_NonProd", "CEM Kafka Prod", "CEM Kafka Prod"], by="boss") == "Kafka team"
    assert groups.load_groups() == {"Kafka team": ["CEM Kafka Prod", "KAFKA_NonProd"]}
    assert groups.find("kafka TEAM") == "Kafka team"
    with pytest.raises(auth.AuthError, match="at least one application"):
        groups.save_group("Empty", [])
    with pytest.raises(auth.AuthError, match="2–60"):
        groups.save_group("x", ["Cache-DB"])


def test_a_new_group_cannot_silently_replace_an_existing_one():
    groups.save_group("Kafka team", ["CEM Kafka Prod"])
    with pytest.raises(auth.AuthError, match="already exists"):
        groups.save_group("kafka team", ["Cache-DB"], replace=False)      # the add-account form
    assert groups.save_group("kafka team", ["CEM Kafka Prod"], replace=False) == "Kafka team"   # same content is fine
    assert groups.save_group("Kafka team", ["Cache-DB"], replace=True) == "Kafka team"         # an explicit edit
    assert groups.load_groups()["Kafka team"] == ["Cache-DB"]


def test_who_is_limited_and_to_what():
    groups.save_group("Kafka team", ["CEM Kafka Prod", "KAFKA_NonProd"])
    groups.save_group("R users", ["R-Studio"])
    auth.add_user("boss", auth.ADMIN, PASSWORD, groups=["R users"])
    auth.add_user("everyone", auth.OWNER, PASSWORD)
    auth.add_user("kafka1", auth.OWNER, PASSWORD, groups=["Kafka team"])
    auth.add_user("both", auth.OWNER, PASSWORD, groups=["Kafka team", "R users", "Kafka team"])

    assert groups.allowed_applications("boss") is None                 # admins are never limited
    assert groups.allowed_applications("everyone") is None             # no group = every application
    assert groups.allowed_applications("KAFKA1") == {"CEM Kafka Prod", "KAFKA_NonProd"}
    assert groups.allowed_applications("both") == {"CEM Kafka Prod", "KAFKA_NonProd", "R-Studio"}
    assert auth.load_users()["both"]["groups"] == ["Kafka team", "R users"]
    assert groups.allowed_applications("nobody-like-this") is None     # not an account: nothing to limit


def test_access_changes_apply_and_a_role_change_lifts_the_limit():
    groups.save_group("R users", ["R-Studio"])
    auth.add_user("boss", auth.ADMIN, PASSWORD)
    auth.add_user("owner1", auth.OWNER, PASSWORD, groups=["R users"])
    auth.set_groups("owner1", [], by="boss")
    assert groups.allowed_applications("owner1") is None
    auth.set_groups("owner1", ["R users"], by="boss")
    assert groups.allowed_applications("owner1") == {"R-Studio"}
    auth.set_role("owner1", auth.ADMIN, by="boss")
    assert groups.allowed_applications("owner1") is None
    with pytest.raises(auth.AuthError, match="does not exist"):
        auth.set_groups("ghost", ["R users"])


def test_a_group_in_use_cannot_be_removed_and_a_missing_group_gives_nothing(stores):
    groups.save_group("R users", ["R-Studio"])
    auth.add_user("owner1", auth.OWNER, PASSWORD, groups=["R users"])
    with pytest.raises(auth.AuthError, match="still given to: owner1"):
        groups.remove_group("R users")
    # If the group disappears anyway (file edited by hand), the user sees nothing rather than everything.
    (stores / "app_groups.json").write_text(json.dumps({"groups": {}}), encoding="utf-8")
    assert groups.allowed_applications("owner1") == frozenset()
    auth.set_groups("owner1", [])
    groups.save_group("R users", ["R-Studio"])
    groups.remove_group("R users")
    assert groups.load_groups() == {}


def test_validation_runs_before_anything_is_created():
    auth.add_user("owner1", auth.OWNER, PASSWORD)
    with pytest.raises(auth.AuthError, match="already exists"):
        auth.check_new_user("OWNER1", auth.OWNER, PASSWORD)
    with pytest.raises(auth.AuthError, match="at least"):
        auth.check_new_user("fresh", auth.OWNER, "short")
    assert auth.check_new_user(" Fresh ", auth.OWNER, PASSWORD) == "fresh"


def test_limit_keeps_only_allowed_applications():
    frame = pd.DataFrame({"Applications": ["R-Studio", "Cache-DB", "R-Studio", None], "Device Name": list("abcd")})
    assert groups.limit(frame, {"R-Studio"})["Device Name"].tolist() == ["a", "c"]
    assert groups.limit(frame, frozenset())["Device Name"].tolist() == []        # limited to nothing
    assert groups.limit(frame, None) is frame                                    # not limited
    assert groups.limit(frame.iloc[0:0], {"R-Studio"}).empty


def test_passwords_never_reach_the_audit_log_or_the_groups_file(stores):
    groups.save_group("R users", ["R-Studio"], by="boss")
    auth.add_user("owner1", auth.OWNER, PASSWORD, by="boss", groups=["R users"])
    assert PASSWORD not in (stores / "auth.jsonl").read_text() + (stores / "app_groups.json").read_text()
    assert '"groups": ["R users"]' in (stores / "auth.jsonl").read_text()
