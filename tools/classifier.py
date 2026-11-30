"""Split findings into OS issues and application issues, and say how sure the split is.

A finding is an OS issue when the operating system team fixes it (distribution packages, kernel,
Windows updates, base network services, OS configuration, hypervisor tools, host agents).
Everything fixed by upgrading or reconfiguring a product is an application issue.

Three sources decide, strongest first:

1. A stored label for the title, set by a person or by the model (Settings page).
2. Title rules: custom rules from config.yaml, then the built-in RULES, first match wins.
3. Evidence in the scan result, used to check the rule and to place titles no rule matches:
   a table of OS packages (fixed with the package manager), a Windows update, or a file
   under an application folder.

Every finding also gets a confidence:
  High    a person's label, a custom rule, a vendor OS advisory, or a rule the evidence agrees with
  Medium  a rule with no supporting evidence, a model label, or evidence alone
  Low     no rule and no evidence (application by default), or a rule the evidence contradicts.
          These are listed for review on the Settings page.
"""
from __future__ import annotations

import re
from typing import Any

import pandas as pd

OS = "OS Issue"
APP = "Application Issue"
UNMATCHED_RULE = "Unmatched (default)"
LABEL_RULE = "AI / manual label"   # a stored label (model or person) decided it
CUSTOM_PREFIX = "Custom rule: "
EVIDENCE_OS_PACKAGES = "Scan result lists OS packages"
EVIDENCE_WINDOWS_UPDATE = "Scan result shows a Windows update"
EVIDENCE_APP_PATH = "Scan result points at an application folder"

HIGH, MEDIUM, LOW = "High", "Medium", "Low"
CONFIDENCE_ORDER = [HIGH, MEDIUM, LOW]
MANUAL_SOURCE = "manual"            # topic_labels.source for a label a person set

# (rule name, topic, pattern) — patterns are case-insensitive.
RULES: list[tuple[str, str, str]] = [
    # Vendor builds of Java ("Red Hat OpenJDK ... (RHSA-...)", "Microsoft OpenJDK ...") are application
    # runtimes, not OS packages, so this rule comes before the distribution-advisory rule.
    ("Java runtime (vendor build)", APP, r"^(red hat|microsoft|azul|oracle|eclipse|amazon) (openjdk|java|corretto|temurin)"),
    ("Linux distribution advisory", OS,
     r"^(red hat (security )?update|oracle enterprise linux|centos|suse|ubuntu|debian|amazon linux|rocky linux"
     r"|almalinux)\b|\brhsa-\d"),
    ("Operating system end of life", OS, r"^eol/obsolete operating system"),
    ("Linux kernel", OS, r"\blinux kernel\b"),
    ("Windows update or component", OS,
     r"^microsoft windows\b|^windows\b|microsoft (desktop window manager|winverifytrust|spnego|internet explorer"
     r"|\.net|asp\.net|xml core|malicious software|malware protection|defender|cumulative security update"
     r"|http/2 protocol|mshtml)|\bsmb(v\d)?\b|null session|\bntlm\b|netbios"),
    ("OS network service", OS,
     r"\bopenssh\b|^ssh\b|\bnfs\b|rpc mountd|\bsnmp\b|\bntp\b|\bicmp\b|tcp timestamp|\bsudo\b|\bglibc\b"
     r"|\bsystemd\b|\bpolkit\b|xdmcp|\bvnc\b"),
    ("OS configuration", OS, r"file permissions|path variable|world writable|passwd|\bumask\b|blank password"),
    ("Virtualisation platform", OS, r"^vmware (tools|esxi|vcenter)"),
    ("Security, monitoring or backup agent", OS,
     r"qualys cloud agent|forescout|trend micro|deep security|networker|splunk universal forwarder"
     r"|system management homepage"),
    ("TLS or certificate configuration", APP,
     r"ssl certificate|secure sockets layer|ssl/tls|\btls\b|\b(tls|ssl)v\d|sweet32|birthday attacks|weak ssl"
     r"|certificate"),
    ("Java runtime", APP, r"\b(oracle java|openjdk|azul|java se|jre|jdk)\b"),
    ("Application or middleware", APP,
     r"apache|log4j|spring|tomcat|elasticsearch|\bbeats\b|kibana|gitlab|jenkins|zookeeper|kafka|nifi|activemq"
     r"|hadoop|\bspark\b|cloudera|mysql|postgres|pgadmin|sql server|oracle database|mongodb|redis|kubernetes"
     r"|docker|grafana|nginx|jetty|jackson|netty|python|node\.js|\bphp\b|\bsas\b|tableau|teradata|openssl"
     r"|\belastic\b|\bjmx\b|jupyter|power bi|libcurl|starlette|nltk|http trace|web server|\bgit\b|metabase"
     r"|web deploy"),
    ("Desktop software", APP,
     r"chrome|microsoft edge|firefox|notepad\+\+|zoom|7-zip|visual studio|visual c\+\+|microsoft office|adobe"
     r"|putty|winscp|wireshark|\bvlc\b|winrar|mobaxterm|pycharm|webex|azure data studio|tortoisesvn"
     r"|citrix workspace|remote desktop manager|rdesktop|microsoft outlook"),
    ("Obsolete software", APP, r"^eol/obsolete software"),
]

# Rules whose title alone settles it: the scanner's own vendor OS advisory or end-of-life notice.
DECISIVE_RULES = {"Linux distribution advisory", "Operating system end of life", "Linux kernel"}

_COMPILED = [(name, topic, re.compile(pattern, re.IGNORECASE)) for name, topic, pattern in RULES]

# What the scan result says about how the finding is fixed.
_OS_PACKAGES = r"^\s*Package\s+Installed Version\s+Required Version"
_WINDOWS_UPDATE = r"\bKB\d{6,}\b[^\n]*(?:is not installed|is missing|not installed)|%windir%|%systemroot%|\\system32\\"
_APP_PATH = (r"(?:^|[\s:=\"'])/(?:opt|app|apps|data\d*|u0\d|home|srv|sas|usr/local|var/lib|var/www|hadoop|cloudera"
             r"|kafka|nifi)/|[A-Za-z]:\\(?:Program Files(?: \(x86\))?|ProgramData|Users|apps?)\\|\.(?:jar|war|ear)\b")
_EVIDENCE = {EVIDENCE_OS_PACKAGES: OS, EVIDENCE_WINDOWS_UPDATE: OS, EVIDENCE_APP_PATH: APP}
EVIDENCE_TEXT = {
    EVIDENCE_OS_PACKAGES: "the scan result is a table of OS packages, so the package manager fixes it",
    EVIDENCE_WINDOWS_UPDATE: "the scan result names a Windows update or system file",
    EVIDENCE_APP_PATH: "the scan result points at a file under an application folder",
}


def _topic(text: Any) -> str | None:
    lowered = str(text or "").strip().lower()
    if lowered.startswith("os"):
        return OS
    if lowered.startswith("app"):
        return APP
    return None


def compile_custom_rules(rules: list[dict[str, Any]] | None) -> list[tuple[str, str, re.Pattern]]:
    """Custom rules from config.yaml (classification.custom_rules). Bad entries are skipped, not fatal."""
    compiled = []
    for rule in rules or []:
        topic = _topic(rule.get("owner")) if isinstance(rule, dict) else None
        pattern = str(rule.get("pattern") or "") if isinstance(rule, dict) else ""
        if not topic or not pattern:
            continue
        try:
            expression = re.compile(pattern, re.IGNORECASE)
        except re.error:
            continue
        compiled.append((CUSTOM_PREFIX + str(rule.get("name") or pattern), topic, expression))
    return compiled


def classify_title(title: str, custom: list[tuple[str, str, re.Pattern]] | None = None) -> tuple[str, str]:
    """Return (topic, rule name) for one finding title, from the title rules alone."""
    text = title or ""
    for name, topic, pattern in [*(custom or []), *_COMPILED]:
        if pattern.search(text):
            return topic, name
    return APP, UNMATCHED_RULE


def classify_titles(titles: pd.Series, overrides: dict[str, str] | None = None) -> pd.DataFrame:
    """Title-only classification (no evidence, no confidence). Kept for callers that only have titles."""
    overrides = overrides or {}
    topic_of: dict[str, str] = {}
    rule_of: dict[str, str] = {}
    for title in pd.unique(titles.dropna()):
        if title in overrides:
            topic_of[title], rule_of[title] = overrides[title], LABEL_RULE
        else:
            topic_of[title], rule_of[title] = classify_title(str(title))
    return pd.DataFrame(
        {"Topic": titles.map(topic_of).fillna(APP), "Topic Rule": titles.map(rule_of).fillna(UNMATCHED_RULE)},
        index=titles.index,
    )


def scan_evidence(results: pd.Series) -> pd.Series:
    """Per finding: which kind of fix the scan result points at (an EVIDENCE_* name), or None."""
    text = results.astype("string").fillna("")
    kind = pd.Series(None, index=results.index, dtype="object")
    # Weakest first, so a stronger signal overwrites a weaker one found in the same text.
    kind[text.str.contains(_APP_PATH, regex=True, case=False)] = EVIDENCE_APP_PATH
    kind[text.str.contains(_WINDOWS_UPDATE, regex=True, case=False)] = EVIDENCE_WINDOWS_UPDATE
    kind[text.str.contains(_OS_PACKAGES, regex=True, case=False)] = EVIDENCE_OS_PACKAGES
    return kind


def _decide(topic: str, rule: str, evidence: str | None) -> tuple[str, str, str]:
    """Combine a title rule with the evidence. Returns (topic, rule shown, confidence)."""
    said = _EVIDENCE.get(evidence)
    if rule == UNMATCHED_RULE:
        if evidence is None:
            return APP, UNMATCHED_RULE, LOW
        return said, evidence, HIGH if evidence == EVIDENCE_OS_PACKAGES else MEDIUM
    if rule.startswith(CUSTOM_PREFIX) or rule in DECISIVE_RULES:
        return topic, rule, HIGH
    if said is None:
        return topic, rule, MEDIUM
    if said == topic:
        return topic, rule, HIGH
    if evidence == EVIDENCE_OS_PACKAGES:
        # The scanner compared installed OS packages: the package manager fixes it, whatever the title names.
        return OS, EVIDENCE_OS_PACKAGES, HIGH
    if topic == OS:
        # An OS-owned agent or component that happens to live under Program Files (VMware Tools, Defender).
        return OS, rule, MEDIUM
    # An application rule, but a Windows update fixes it (Office, SQL Server drivers): ownership is a team
    # decision, so keep the rule and send it for review.
    return topic, rule, LOW


def classify_findings(frame: pd.DataFrame, labels: dict[str, str] | None = None,
                      label_sources: dict[str, str] | None = None,
                      custom_rules: list[dict[str, Any]] | None = None) -> pd.DataFrame:
    """Classify every finding in ``frame`` (needs "Title"; uses "Results" when present).

    Returns Topic, Topic Rule, Topic Confidence and Topic Evidence, indexed like ``frame``. The decision
    is per title: the evidence of all its findings is pooled and the most common kind counts, so one
    title never splits between the two teams.
    """
    labels, label_sources = labels or {}, label_sources or {}
    custom = compile_custom_rules(custom_rules)
    titles = frame["Title"]
    unique = [title for title in pd.unique(titles.dropna())]
    by_rule = {title: classify_title(str(title), custom) for title in unique if title not in labels}

    # Evidence is only read where it can matter: not for labelled titles or titles a decisive rule settles.
    needs = [title for title, (_, rule) in by_rule.items()
             if rule not in DECISIVE_RULES and not rule.startswith(CUSTOM_PREFIX)]
    evidence_of: dict[str, str | None] = {}
    if needs and "Results" in frame.columns:
        rows = frame.loc[titles.isin(needs), ["Title", "Results"]]
        kinds = scan_evidence(rows["Results"])
        found = rows.assign(_kind=kinds).dropna(subset=["_kind"])
        if not found.empty:
            share = found.groupby("Title")["_kind"].agg(lambda s: s.value_counts().index[0])
            counts = found.groupby("Title").size() / rows.groupby("Title").size()
            evidence_of = {title: kind for title, kind in share.items() if counts.get(title, 0) >= 0.5}

    decided: dict[str, tuple[str, str, str, str]] = {}
    for title in unique:
        if title in labels:
            manual = str(label_sources.get(title, "")).startswith(MANUAL_SOURCE)
            decided[title] = (labels[title], LABEL_RULE, HIGH if manual else MEDIUM, "")
            continue
        topic, rule = by_rule[title]
        evidence = evidence_of.get(title)
        topic, rule, confidence = _decide(topic, rule, evidence)
        decided[title] = (topic, rule, confidence, EVIDENCE_TEXT.get(evidence, ""))

    def column(position: int, default: str) -> pd.Series:
        return titles.map({title: value[position] for title, value in decided.items()}).fillna(default)

    return pd.DataFrame({"Topic": column(0, APP), "Topic Rule": column(1, UNMATCHED_RULE),
                         "Topic Confidence": column(2, LOW), "Topic Evidence": column(3, "")}, index=frame.index)


def os_family(operating_system: str | None) -> str:
    """Collapse a scanner OS string to a short key, e.g. 'RHEL 8' or 'Windows Server 2019'."""
    text = str(operating_system or "")
    match = re.search(r"red hat enterprise linux(?: server)? (\d+)", text, re.IGNORECASE)
    if match:
        return f"RHEL {match.group(1)}"
    match = re.search(r"windows server (\d{4})", text, re.IGNORECASE)
    if match:
        return f"Windows Server {match.group(1)}"
    lowered = text.lower()
    if "windows" in lowered:
        return "Windows"
    if "vmware" in lowered or "esxi" in lowered:
        return "VMware"
    if any(word in lowered for word in ("linux", "suse", "ubuntu", "centos", "debian")):
        return "Linux (other)"
    return "Other / unknown"
