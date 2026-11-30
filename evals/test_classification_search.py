"""Evidence-backed OS / application classification, the server search, and the Overview insights."""
from __future__ import annotations

import pandas as pd

from agents import base_agent, gateway
from agents.classifier import TopicClassifierAgent
from evals import mock_llm
from tools import classifier, server_search
from tools.classifier import APP, HIGH, LOW, MEDIUM, OS
from workflows import insights

RPM_TABLE = "Package\tInstalled Version\tRequired Version\nlibcurl\t7.61.1-30.el8\t7.61.1-34.el8"
KB_MISSING = "KB5002700 is not installed\n%windir%\\system32\\mso.dll Version is 16.0.5000.1000"
JAR_PATH = "PATH\tVERSION\n/opt/product/lib/log4j-core-2.11.1.jar\t2.11.1"


def classify(rows: list[tuple[str, str]], **kwargs) -> pd.DataFrame:
    frame = pd.DataFrame(rows, columns=["Title", "Results"])
    return pd.concat([frame, classifier.classify_findings(frame, **kwargs)], axis=1).set_index("Title")


# ---- classification ------------------------------------------------------------------------
def test_vendor_os_advisory_is_high_confidence_without_reading_evidence():
    out = classify([("Red Hat Update for kernel (RHSA-2026:89816)", "")])
    assert out.iloc[0][["Topic", "Topic Confidence"]].tolist() == [OS, HIGH]


def test_os_package_evidence_overrides_an_application_rule():
    # The title names a library, but the scanner compared OS packages: the package manager fixes it.
    out = classify([("Libcurl Denial of Service (DoS) Vulnerability", RPM_TABLE)])
    row = out.iloc[0]
    assert (row["Topic"], row["Topic Rule"], row["Topic Confidence"]) == (OS, classifier.EVIDENCE_OS_PACKAGES, HIGH)


def test_application_rule_with_windows_update_evidence_goes_to_review():
    out = classify([("Microsoft Office Security Update for August 2026", KB_MISSING)])
    assert out.iloc[0][["Topic", "Topic Confidence"]].tolist() == [APP, LOW]


def test_rule_confirmed_by_evidence_is_high_and_unconfirmed_is_medium():
    out = classify([("Apache Log4j Remote Code Execution (RCE) Vulnerability (Log4Shell)", JAR_PATH),
                    ("Apache CXF Multiple Vulnerabilities", "")])
    assert out["Topic"].tolist() == [APP, APP]
    assert out["Topic Confidence"].tolist() == [HIGH, MEDIUM]


def test_unmatched_title_is_placed_by_evidence_or_left_for_review():
    out = classify([("Some New Product Flaw", RPM_TABLE), ("Another New Product Flaw", JAR_PATH),
                    ("Host Vulnerable to Januscape (CVE-2026-53359)", "")])
    assert out["Topic"].tolist() == [OS, APP, APP]
    assert out["Topic Confidence"].tolist() == [HIGH, MEDIUM, LOW]
    assert out["Topic Rule"].iloc[2] == classifier.UNMATCHED_RULE


def test_one_title_never_splits_between_teams():
    rows = [("Some New Product Flaw", RPM_TABLE)] * 3 + [("Some New Product Flaw", "")]
    frame = pd.DataFrame(rows, columns=["Title", "Results"])
    assert classifier.classify_findings(frame)["Topic"].nunique() == 1


def test_stored_labels_win_and_a_persons_label_outranks_the_models():
    title_a, title_b = "Microsoft Office Security Update for August 2026", "Apache CXF Multiple Vulnerabilities"
    out = classify([(title_a, KB_MISSING), (title_b, "")], labels={title_a: OS, title_b: OS},
                   label_sources={title_a: classifier.MANUAL_SOURCE, title_b: "model:gpt-oss-120b"})
    assert out["Topic"].tolist() == [OS, OS]
    assert out["Topic Rule"].tolist() == [classifier.LABEL_RULE] * 2
    assert out["Topic Confidence"].tolist() == [HIGH, MEDIUM]


def test_custom_rules_run_first_and_bad_ones_are_skipped():
    rules = [{"name": "Office via Windows Update", "owner": "OS", "pattern": "^microsoft (office|outlook) "},
             {"name": "broken", "owner": "OS", "pattern": "(unclosed"}, {"owner": "nobody", "pattern": "x"}]
    out = classify([("Microsoft Office Security Update for August 2026", KB_MISSING)], custom_rules=rules)
    row = out.iloc[0]
    assert (row["Topic"], row["Topic Confidence"]) == (OS, HIGH)
    assert row["Topic Rule"] == classifier.CUSTOM_PREFIX + "Office via Windows Update"
    assert len(classifier.compile_custom_rules(rules)) == 1


def test_findings_without_a_title_or_results_column_do_not_break():
    frame = pd.DataFrame({"Title": ["Apache CXF Multiple Vulnerabilities", None]})
    out = classifier.classify_findings(frame)
    assert out["Topic"].tolist() == [APP, APP] and out["Topic Confidence"].tolist() == [MEDIUM, LOW]


def test_model_second_opinion_receives_the_evidence(monkeypatch, tmp_path):
    # Only the mock endpoint may be called: ignore the real .env and the endpoints saved on the Settings page.
    monkeypatch.setattr(base_agent, "dotenv_values", lambda *a, **k: {})
    monkeypatch.setattr(gateway, "endpoints_file", lambda: tmp_path / "no_endpoints.json")
    monkeypatch.setenv("LLM_BASE_URL", "http://127.0.0.1:8798/v1")
    monkeypatch.setenv("LLM_MODEL", "")
    server = mock_llm.start(8798)
    seen_before = len(mock_llm.requests_seen)
    try:
        titles = ["Microsoft Office Security Update for August 2026", "Metabase SQL Injection Vulnerability"]
        hints = {titles[0]: "the scan result names a Windows update or system file"}
        labels, _ = TopicClassifierAgent().classify(titles, hints)
    finally:
        server.shutdown()
    assert len(mock_llm.requests_seen) == seen_before + 1          # exactly one call, and it went to the mock
    assert labels == {titles[0]: OS, titles[1]: APP}               # the mock keys on "windows", present only in the hint


# ---- server search ---------------------------------------------------------------------------
SERVERS = pd.DataFrame({"Device Name": ["10.9.2.22", "10.9.2.221", "110.9.2.22", "10.8.174.5", "10.7.0.7"],
                        "Host Name": ["kts01", "kts02", None, "SAS-Prod-01", None]})


def found(query, hostnames=None):
    return SERVERS.loc[server_search.mask(SERVERS, query, hostnames), "Device Name"].tolist()


def test_complete_address_matches_that_server_only():
    assert found("10.9.2.22") == ["10.9.2.22"]


def test_start_of_an_address_matches_the_range_but_not_a_longer_first_octet():
    assert found("10.9.2.") == ["10.9.2.22", "10.9.2.221"]
    assert found("10.9") == ["10.9.2.22", "10.9.2.221"]


def test_host_name_text_is_case_insensitive_and_can_come_from_a_lookup():
    assert found("sas-prod") == ["10.8.174.5"]
    assert found("gpu", {"10.7.0.7": "gpu-dev-01"}) == ["10.7.0.7"]


def test_several_terms_and_empty_queries():
    assert found("10.7.0.7, kts01;10.8.174.5") == ["10.9.2.22", "10.8.174.5", "10.7.0.7"]
    assert found("") == SERVERS["Device Name"].tolist() and found(None) == SERVERS["Device Name"].tolist()
    assert found("nothing-like-this") == []


def test_search_text_is_never_treated_as_a_pattern():
    assert found("kts0.") == [] and found("(") == []


# ---- overview insights -----------------------------------------------------------------------
def test_mbss_numbers_and_points():
    mbss = pd.DataFrame({
        "Device Name": ["a", "a", "b", "c"], "Applications": ["App1", "App1", "App1", "App2"],
        "Criticality": ["Critical", "High", "Critical", "Low"], "Qualys Control ID": ["1", "2", "1", "3"],
        "Control Description": ["Root login", "Audit", "Root login", "Banner"], "Days Failing": [10, 20, 30, 40],
        "Environment": ["Production", "Production", "Development", "Development"]})
    devices = pd.DataFrame({"Device Name": ["a", "b", "c", "d"]})
    numbers = insights.mbss_numbers(mbss, devices)
    assert (numbers["failed"], numbers["critical"], numbers["servers"], numbers["servers_in_scope"]) == (4, 2, 3, 4)
    assert numbers["controls"] == 3 and numbers["median_days"] == 25 and numbers["production"] == 2
    text = " ".join(insights.mbss_points(mbss, devices))
    assert "2 of 4 failed checks (50%) are Critical" in text and "“Root login”: 2 servers" in text
    assert "App1 has the most critical failed checks: 2 on 2 servers" in text
    assert insights.mbss_points(mbss.iloc[0:0], devices) == []


def test_cs_coverage_and_points():
    cs = pd.DataFrame({
        "Device Name": ["a", "b", "c", "d"], "Applications": ["App1", "App1", "App2", "App2"],
        "Environment": ["Production", "Production", "Development", "Production"],
        "Antivirus State": ["Implemented", "Gap", "Exception", "Not in scope"],
        "EDR State": ["Implemented", "Partial", "Implemented", "Implemented"],
        "Gaps": [0, 2, 0, 0]})
    coverage = insights.control_coverage(cs).set_index("Control")
    assert coverage.loc["Antivirus", ["in_scope", "implemented", "gaps", "exceptions"]].tolist() == [2, 1, 1, 1]
    assert coverage.loc["Antivirus", "coverage"] == 0.5 and coverage.loc["EDR", "coverage"] == 0.75
    text = " ".join(insights.cs_points(cs))
    assert "3 of 4 servers (75%) have every applicable control in place; 1 have at least one gap" in text
    assert "Weakest control: Antivirus at 50%" in text and "Strongest: EDR at 75%" in text
    assert "1 of 3 production servers (33%) have a gap" in text
    assert "App1 has the most gaps: 2 across 2 servers" in text
    assert "1 approved exceptions are on record" in text
