"""Group similar findings so one fix is planned once, and read the fix the report already gives.

* Vulnerabilities are grouped by the kind of fix that closes them: every kernel advisory is closed by
  one kernel update and a reboot, every other Linux package advisory by one update run, the monthly
  Windows updates by the newest cumulative update, and the rest by product (Log4j, Java, Tomcat ...).
* Failed MBSS checks are grouped by control family (SSH settings, audit and logging, mount options ...).
* CS controls need no grouping: the control is the group.

``report_fix`` reads what the scanner already says about the fix: the packages and the version each
needs, the missing Windows patches, the installed paths of a product, and the Solution text. Nothing
here calls the model. Plain pandas, no Streamlit.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable

import pandas as pd

from guardrails.input_checks import strip_html
from tools import reboot
from tools.data_loader import CS_CONTROLS, SEVERITY_ORDER

HOST, SERVICE, NONE = "host", "service", "none"
RESTART_LABEL = {HOST: "Host reboot", SERVICE: "Service restart", NONE: "No restart"}
_RESTART_RANK = {HOST: 0, SERVICE: 1, NONE: 2}
GAP_STATES = ("Gap", "Partial")
OTHER = "Other findings"

GROUP, GROUP_KEY, RESTART = "Fix Group", "Fix Group Key", "Restart"
FAMILY = "Control Family"

_LINUX = r"(?:red hat|oracle enterprise linux|centos|rocky linux|almalinux|amazon linux|suse enterprise linux|ubuntu|debian)"
# Microsoft products that are not closed by a Windows update: they fall to the per-product groups.
_NOT_WINDOWS = (r"sql server|office|outlook|excel|word|powerpoint|access|onenote|visio|project|365|edge|visual studio|"
                r"visual c\+\+|teams|sharepoint|exchange|onedrive|azure|power ?shell|\.net|asp\.net|dynamics|skype")


@dataclass(frozen=True)
class Kind:
    """One kind of fix. ``pattern`` is matched against the finding title, without regard to case."""
    key: str
    label: str
    pattern: str
    fix: str
    restart: str = SERVICE


# First match wins, so the order matters: a specific fix (Log4j) comes before a general one (end of life).
KINDS: tuple[Kind, ...] = (
    Kind("eol_os", "Operating system past end of support", r"^eol/obsolete operating system",
         "No patch closes this: upgrade the server to a supported operating system release, or replace it.", HOST),
    Kind("log4j", "Apache Log4j", r"log4j|log4shell",
         "Upgrade log4j-core to a fixed 2.x release in every path the scan lists, and replace or remove Log4j 1.x; "
         "then restart the Java services that load it."),
    Kind("kernel", "Linux kernel updates", rf"^{_LINUX}\b.*\bkernel\b|^linux kernel\b",
         "Install the newest kernel and reboot. The newest kernel closes every older kernel advisory at once, so "
         "this is one change per server however many advisories are open.", HOST),
    # "update for <package>": a vendor JDK for middleware ("Red Hat OpenJDK Java ... Security Update") is no package
    Kind("linux_packages", "Linux package updates", rf"^{_LINUX}\b.*\b(?:update|notification|advisory) for\b",
         "Apply the pending package updates in one run (the report lists each package and the version it needs), "
         "then restart the services that use the updated libraries."),
    Kind("network_services", "Exposed network services",
         r"^readable snmp|snmp protocol version|^nfs exported|^rpc mountd|smb version 1|smb signing|null session|"
         r"^telnet|anonymous ftp|\bftp server\b|jmx authentication|netbios|\brsh\b|\brlogin\b|without acl|"
         r"default (?:community|credentials|password)",
         "Switch the service off where it is not needed; otherwise require authentication, limit the clients "
         "allowed to connect and use the current protocol version."),
    Kind("dotnet", "Microsoft .NET updates", r"^microsoft (?:\.net|asp\.net)",
         "Install the current .NET Framework update through Windows Update and the current .NET / ASP.NET Core "
         "runtime, then restart the applications that run on it."),
    Kind("browsers", "Web browsers", r"^(?:microsoft edge|google chrome|mozilla firefox|chromium)\b",
         "Update the browser to the current version, or remove it where the server does not need a browser.", NONE),
    Kind("windows", "Windows updates", rf"^microsoft (?!(?:{_NOT_WINDOWS})\b)|^windows\b",
         "Install the newest monthly cumulative update: it contains all the earlier ones, so one installation and "
         "one restart close the whole list.", HOST),
    Kind("java", "Java runtime",
         r"\bopenjdk\b|\bjava se\b|java standard edition|^oracle java|^azul\b|corretto|temurin|^ibm java|\bjdk\b|\bjre\b",
         "Upgrade the JDK / JRE to the newest patch release of its version line in every path the scan lists, then "
         "restart the Java services so they run on it."),
    Kind("tls", "TLS and certificates",
         r"ssl certificate|ssl/tls|\btls\b|\bssl(?:v\d)?\b|secure sockets layer|x\.509|certificate|\bcipher|"
         r"diffie-hellman|birthday attack|key exchange",
         "Renew expired or weak certificates, and switch off old protocol versions and weak ciphers on the listed "
         "ports; then reload the service."),
    Kind("ssh", "SSH service", r"\bssh\b|openssh",
         "Update OpenSSH, remove weak ciphers, MACs and key exchange methods from sshd_config and reload sshd; lock "
         "or re-key any account reported as guessable."),
    Kind("eol_software", "Software past end of support", r"^eol/obsolete software",
         "Remove the software, or upgrade it to a version the vendor still supports."),
    Kind("hypervisor", "VMware ESXi and vCenter", r"^vmware (?:esxi|vcenter)",
         "Apply the current ESXi / vCenter patch release in a host maintenance window, after the guests are moved "
         "or stopped.", HOST),
)
_COMPILED = tuple((kind, re.compile(kind.pattern, re.IGNORECASE)) for kind in KINDS)
_BY_KEY = {kind.key: kind for kind in KINDS}

# Linux packages whose update only takes effect after a reboot (everything on the server uses them).
_CORE_PACKAGES = re.compile(r"\b(?:glibc|systemd|dbus|linux-firmware|microcode_ctl|grub2|shim)\b", re.IGNORECASE)

# ---- products (the catch-all group) -----------------------------------------------------------------
_VENDORS = {"microsoft", "apache", "oracle", "vmware", "ibm", "dell", "hp", "hpe", "cisco", "google", "mozilla",
            "adobe", "jetbrains", "splunk", "mobatek", "forescout", "eclipse", "amazon", "citrix", "sap", "sas",
            "cloudera", "hashicorp", "docker", "nvidia", "intel", "trend", "hewlett", "symantec", "mcafee"}
# Products whose titles are worded in several ways: every wording belongs to one group.
_PRODUCTS: tuple[tuple[str, str], ...] = (
    ("Elastic Stack", r"^elastic|\bkibana\b|\blogstash\b"),      # Elasticsearch, Kibana and Beats are released together
    ("VMware Tools", r"^vmware tools"),
    ("Microsoft SQL Server", r"^microsoft sql server"),
    ("Microsoft Visual Studio", r"visual studio"),
    ("Microsoft Office", r"^microsoft (?:office|outlook|excel|word|powerpoint|access|onenote|visio|project|365)\b"),
    ("Azure Data Studio", r"^azure data studio"),
    ("Oracle MySQL", r"\bmysql\b"),
    ("PostgreSQL", r"^postgres"),
    ("pgAdmin", r"^pgadmin"),
    ("GitLab", r"^gitlab"),
    ("Zoom", r"^zoom\b"),
    ("Grafana", r"^grafana"),
    ("Python", r"^python\b"),
    ("Redis", r"^redis\b"),
    ("MongoDB", r"^mongodb"),
    ("Spring Framework", r"^spring\b"),
    ("Apache Tomcat", r"^apache tomcat"),
    ("Jenkins", r"^jenkins"),
    ("Splunk Universal Forwarder", r"^splunk universal"),
)
_PRODUCT_PATTERNS = tuple((name, re.compile(pattern, re.IGNORECASE)) for name, pattern in _PRODUCTS)
# First words that describe a weakness, not a product: such titles go to "Other findings".
_NOT_A_PRODUCT = {"file", "null", "user", "users", "web", "host", "http", "https", "x", "path", "remote", "default",
                  "account", "accounts", "server", "service", "hidden", "weak", "global", "built-in", "guest",
                  "administrator", "smbv2", "smbv3", "unix", "linux", "windows", "the", "a", "an"}
_STOP = re.compile(
    r"\b(?:multiple|security|remote|denial|information|improper|authentication|authorization|arbitrary|local|"
    r"privilege|elevation|uncontrolled|heap|buffer|untrusted|unauthenticated|insecure|cross-site|code|command|"
    r"vulnerabilit\w*|prior|update\w*|critical|detected|server-side|out-of-bounds|use-after-free|stack|integer|"
    r"memory|path|directory|open redirect|missing|patch|dos|rce|xss|csrf|ssrf|bypass|disclosure|injection|overflow|"
    r"exposure|spoofing|tampering|deserialization|hijacking|parsing|common/default|default|versions?|less than|"
    r"before|through|and earlier|based on|installer|sql injection)\b|\(|\d+(?:\.[\dx]+)+|:| - ",
    re.IGNORECASE)
_ADVISORY = re.compile(r"\b(?:RHSA|RHBA|ELSA|SUSE-SU|ALAS|USN|DSA)-[\w:.\-]*\d", re.IGNORECASE)
_KB = re.compile(r"\bKB\d{6,8}\b", re.IGNORECASE)


def product(title: str) -> str:
    """The product a finding title names, for example 'Apache Tomcat' ('' when it names none)."""
    text = re.sub(r"^eol/obsolete software:\s*", "", str(title or "").strip(), flags=re.IGNORECASE)
    for name, pattern in _PRODUCT_PATTERNS:
        if pattern.search(text):
            return name
    head = _STOP.split(text, maxsplit=1)[0]
    words = [word.strip(" -,.'\"") for word in re.split(r"[\s,]+", head)]
    words = [word for word in words if word]
    if not words or words[0].casefold() in _NOT_A_PRODUCT:
        return ""
    keep = 2 if words[0].casefold() in _VENDORS else 1     # "Apache CXF", "Dell NetWorker"; "Node.js", "7-Zip"
    return " ".join(words[:keep])


def kind_of(title: str) -> tuple[str, str, str]:
    """(group key, group label, restart) for one finding title."""
    text = str(title or "")
    for kind, pattern in _COMPILED:
        if pattern.search(text):
            restart = kind.restart
            if kind.key == "linux_packages" and _CORE_PACKAGES.search(text):
                restart = HOST
            return kind.key, kind.label, restart
    name = product(text)
    if name:
        return f"product:{name.casefold()}", name, SERVICE
    return "other", OTHER, SERVICE


def fix_text(key: str, label: str = "") -> str:
    """What closes a group, in a sentence or two."""
    if key in _BY_KEY:
        return _BY_KEY[key].fix
    if key.startswith("product:"):
        return (f"Upgrade {label or 'the product'} to the fixed version named in the report's solution, on every "
                "server and in every path the scan lists, then restart its service.")
    return "The findings in this group have different fixes: open each one for the report's solution."


def with_groups(vulns: pd.DataFrame) -> pd.DataFrame:
    """The vulnerability rows with Fix Group, Fix Group Key and Restart columns (computed once per title),
    and the Reboot flag of tools/reboot. Restart is "host" wherever the flag says a reboot is needed, so a
    package update that turns out to include the kernel counts as a reboot too."""
    if vulns.empty or GROUP in vulns.columns:
        return vulns
    vulns = reboot.with_flags(vulns, "vulnerabilities")
    kinds = {title: kind_of(title) for title in vulns["Title"].dropna().unique()}
    labels: dict[str, str] = {}
    for key, label, _ in kinds.values():            # one spelling per group ("Apache Zookeeper" / "ZooKeeper")
        labels[key] = min(labels.get(key, label), label)
    titles = vulns["Title"]
    return vulns.assign(**{
        GROUP_KEY: titles.map({title: key for title, (key, _, _) in kinds.items()}).fillna("other"),
        GROUP: titles.map({title: labels[key] for title, (key, _, _) in kinds.items()}).fillna(OTHER),
        RESTART: titles.map({title: restart for title, (_, _, restart) in kinds.items()}).fillna(SERVICE)
                       .where(vulns[reboot.REBOOT].ne(reboot.YES), HOST),
    })


def _worst(values: pd.Series, order: list[str]) -> str:
    present = set(values.dropna())
    return next((level for level in order if level in present), "Unknown")


def _restart(values: pd.Series) -> str:
    return min(values, key=lambda value: _RESTART_RANK.get(value, 9)) if len(values) else NONE


def vulnerability_groups(vulns: pd.DataFrame) -> pd.DataFrame:
    """One row per fix group, the group that touches most servers first."""
    columns = ["Group", "Findings", "Unique findings", "Servers", "Worst severity", "Past SLA", "Oldest (days)",
               "Owner", "Restart", GROUP_KEY]
    if vulns.empty:
        return pd.DataFrame(columns=columns)
    frame = with_groups(vulns)
    rows = []
    for (key, label), part in frame.groupby([GROUP_KEY, GROUP], sort=False):
        owners = part["Topic"].value_counts() if "Topic" in part else pd.Series(dtype="int64")
        rows.append({
            "Group": label, "Findings": len(part), "Unique findings": int(part["Title"].nunique()),
            "Servers": int(part["Device Name"].nunique()), "Worst severity": _worst(part["Severity"], SEVERITY_ORDER),
            "Past SLA": int(part["SLA Status"].eq("Breached").sum()) if "SLA Status" in part else 0,
            "Oldest (days)": int(part["Ageing in Days"].max()) if "Ageing in Days" in part else 0,
            "Owner": owners.index[0] if len(owners) == 1 else "Mixed" if len(owners) else "",
            "Restart": RESTART_LABEL[_restart(part[RESTART])], GROUP_KEY: key,
        })
    rank = {name: index for index, name in enumerate(SEVERITY_ORDER)}
    table = pd.DataFrame(rows, columns=columns)
    table["_rank"] = table["Worst severity"].map(rank).fillna(9)
    return (table.sort_values(["Servers", "Past SLA", "_rank", "Findings"], ascending=[False, False, True, False])
            .drop(columns="_rank").reset_index(drop=True))


# ---- MBSS control families --------------------------------------------------------------------------
_LINUX_FAMILIES: tuple[tuple[str, str, str], ...] = (
    ("SSH server settings", r"sshd?_config|\bssh\b",
     "Set the listed options in /etc/ssh/sshd_config in one edit and reload sshd. Keep a second session open "
     "until a new login works."),
    ("SELinux", r"selinux|setroubleshoot|mcstrans|apparmor",
     "Bring SELinux to enforcing with the targeted policy (test in permissive mode first) and remove the "
     "troubleshooting packages."),
    ("Kernel and network parameters",
     r"net\.ipv[46]|network parameter|sysctl|kernel\.|\baslr\b|randomiz|nx/xd|core dump|ip forwarding|\bicmp\b|"
     r"redirects?\b|source.rout|status of the ipv6|\(dccp\)|\(sctp\)|\(tipc\)|\(rds\)",
     "Put the listed values in one file under /etc/sysctl.d/ and load it with sysctl --system. No restart is "
     "needed."),
    ("Audit, logging and file integrity",
     r"audit|journald|rsyslog|syslog|log file|logrotate|\baide\b|logging|/var/log/",
     "Add the listed audit rules and logging options, install and initialise AIDE, then restart auditd and the "
     "log service."),
    ("File systems and mount options",
     r"partition|\bmount|fstab|/dev/shm|sticky|world.writable|ungrouped|unowned|removable|\busb\b|cramfs|squashfs|"
     r"\budf\b|file ?system|automount|autofs",
     "Add the nodev / nosuid / noexec options in /etc/fstab and remount; a separate partition needs a planned "
     "change. Fix the listed files without an owner or group."),
    ("Accounts, passwords and sessions",
     r"password|passwd|account|\buid\b|\bgid\b|login|\bpam\b|pam_|sudo|tmout|umask|shadow|root-level|lockout|"
     r"user home|home director|\bsu\b|wheel|inactiv|credential|user-list|\bgdm\b",
     "Apply the password age, lockout and session time-out settings (login.defs, PAM, the shell profile) and "
     "review the listed accounts one by one."),
    ("Scheduled jobs and file permissions", r"permission|ownership|\bcron|\bat\.(?:allow|deny)|owner|\bsuid\b|\bsgid\b",
     "Set the owner and mode the baseline expects on the listed files and directories (chown / chmod)."),
    ("Firewall and time", r"firewall|ip6?tables|nftables|loopback traffic|chrony|\bntp\b|time synchron",
     "Enable the host firewall with the agreed rules and point time synchronisation at the approved servers."),
    ("Boot and system banners", r"grub|boot ?loader|single user|secure boot|\bgpg|crypto.polic|\bfips\b|banner|motd|/etc/issue",
     "Protect the boot loader, set the system crypto policy and install the approved login banner."),
    ("Unneeded packages and services",
     r"package|service|installed|daemon|server\b|x11|avahi|telnet|rsync|cups|rpcbind|\bnfs\b|snmp|\bftp\b|dhcp|\bdns\b|"
     r"ldap|samba|squid|dovecot|\bnis\b|xinetd|bluetooth|wireless|prelink|mail transfer|postfix|sendmail",
     "Remove the packages and disable the services the server does not need, after the application owner confirms "
     "none of them is in use."),
)
_WINDOWS_FAMILIES: tuple[tuple[str, str, str], ...] = (
    ("Windows audit policy", r"audit setting|advanced audit|\baudit\b|maximum log size|process creation events",
     "Set the advanced audit policy through the hardening GPO (or auditpol on a stand-alone server)."),
    ("Windows Firewall", r"windows firewall|firewall",
     "Turn the firewall on for every profile and set the log file and size through the hardening GPO."),
    ("Windows user rights", r"granted the '.*' right|user rights",
     "Correct the user rights assignment in the hardening GPO, after checking which service accounts need the right."),
    ("Windows remote access (RDP, WinRM)",
     r"terminal services|remote desktop|\brdp\b|winrm|remote (?:connections|assistance)|network level authentication|"
     r"secure rpc|rpc endpoint",
     "Apply the Remote Desktop and WinRM settings through the hardening GPO; test a remote session before closing "
     "the change."),
    ("Windows logon, accounts and network security",
     r"interactive logon|password|account|lockout|\buac\b|user account control|credential|kerberos|\bntlm\b|"
     r"lan manager|logon|network security|network server|network client|administrator|enumerate",
     "Apply the Security Options values through the hardening GPO; check older systems still authenticate "
     "before enforcing."),
    ("Windows Defender and updates",
     r"defender|antivirus|behavior monitoring|unwanted applications|scan all|updates|real-time protection|"
     r"attack surface|smartscreen|dangerous websites",
     "Enable the Defender protections and the update settings through the hardening GPO."),
)
_OTHER_FAMILY = ("Other baseline settings",
                 "These settings have no common fix: open a control for the baseline's own remediation text.")
_WINDOWS_OTHER = ("Windows policy settings",
                  "Apply the listed administrative template settings through the hardening GPO and run gpupdate.")
_FAMILY_FIX = {name: fix for name, _, fix in _LINUX_FAMILIES + _WINDOWS_FAMILIES}
_FAMILY_FIX.update(dict([_OTHER_FAMILY, _WINDOWS_OTHER]))
_LINUX_COMPILED = tuple((name, re.compile(pattern, re.IGNORECASE)) for name, pattern, _ in _LINUX_FAMILIES)
_WINDOWS_COMPILED = tuple((name, re.compile(pattern, re.IGNORECASE)) for name, pattern, _ in _WINDOWS_FAMILIES)


def control_family(description: str, os_family: str = "") -> str:
    """The family of one MBSS control, from its description and the server's OS family."""
    text = str(description or "")
    windows = "windows" in str(os_family or "").casefold()
    for name, pattern in (_WINDOWS_COMPILED if windows else _LINUX_COMPILED):
        if pattern.search(text):
            return name
    return _WINDOWS_OTHER[0] if windows else _OTHER_FAMILY[0]


def family_fix(family: str) -> str:
    return _FAMILY_FIX.get(family, _OTHER_FAMILY[1])


def with_families(mbss: pd.DataFrame) -> pd.DataFrame:
    """The failed MBSS checks with a Control Family column and the Reboot flag of tools/reboot."""
    if mbss.empty or FAMILY in mbss.columns:
        return mbss
    mbss = reboot.with_flags(mbss, "mbss")
    os_column = mbss["OS Family"].astype("string").fillna("") if "OS Family" in mbss else pd.Series("", index=mbss.index)
    pairs = pd.DataFrame({"d": mbss["Control Description"].astype("string").fillna(""), "o": os_column})
    known = {(d, o): control_family(d, o) for d, o in pairs.drop_duplicates().itertuples(index=False)}
    return mbss.assign(**{FAMILY: [known[pair] for pair in zip(pairs["d"], pairs["o"])]})


def mbss_groups(mbss: pd.DataFrame) -> pd.DataFrame:
    """One row per control family, the family that fails on most servers first."""
    columns = ["Group", "Failed checks", "Controls", "Servers", "Servers to reboot", "Worst criticality",
               "Longest failing (days)"]
    if mbss.empty:
        return pd.DataFrame(columns=columns)
    frame = with_families(mbss)
    rows = []
    for family, part in frame.groupby(FAMILY, sort=False):
        rows.append({
            "Group": family, "Failed checks": len(part), "Controls": int(part["Control Description"].nunique()),
            "Servers": int(part["Device Name"].nunique()),
            "Servers to reboot": int(part.loc[part[reboot.REBOOT] == reboot.YES, "Device Name"].nunique()),
            "Worst criticality": _worst(part["Criticality"], SEVERITY_ORDER) if "Criticality" in part else "Unknown",
            "Longest failing (days)": int(part["Days Failing"].max()) if "Days Failing" in part else 0,
        })
    return (pd.DataFrame(rows, columns=columns).sort_values(["Servers", "Failed checks"], ascending=False)
            .reset_index(drop=True))


# ---- CS controls ------------------------------------------------------------------------------------
CS_FIX = {
    "Supported OS": "Upgrade or replace the operating system with a release the vendor still supports (the "
                    "report lists the server as running an obsolete one).",
    "Vulnerability scan": "Open the scanner's network path to the server if it is not reachable, give the scanner "
                          "an authenticated scan account, and confirm the next scan is authenticated.",
    "EDR": "Install the EDR sensor and confirm the server appears in the EDR console.",
    "Antivirus": "Install the antivirus agent and check it reports to the console with current signatures.",
    "SIEM": "Forward the server's logs to the SIEM and confirm events arrive.",
    "Attivo": "Onboard the server to the Attivo deception platform and confirm it shows as protected in the "
              "Attivo console.",
    "Qualys agent": "Install the Qualys Cloud Agent and confirm it checks in.",
}


def cs_groups(cs: pd.DataFrame) -> pd.DataFrame:
    """One row per CS control that has a gap or is only partly in place."""
    columns = ["Control", "Gap", "Partial", "Servers", "Fix"]
    rows = []
    for control in CS_CONTROLS:
        column = f"{control} State"
        if cs.empty or column not in cs:
            continue
        gap, partial = int(cs[column].eq("Gap").sum()), int(cs[column].eq("Partial").sum())
        if gap or partial:
            rows.append({"Control": control, "Gap": gap, "Partial": partial,
                         "Servers": int(cs.loc[cs[column].isin(GAP_STATES), "Device Name"].nunique()),
                         "Fix": CS_FIX.get(control, "Onboard the server to the control.")})
    return pd.DataFrame(rows, columns=columns).sort_values("Servers", ascending=False).reset_index(drop=True)


def cs_gap_names(row: pd.Series | dict[str, Any]) -> list[str]:
    """The controls one server lacks or has only partly."""
    return [control for control in CS_CONTROLS if row.get(f"{control} State") in GAP_STATES]


# ---- one row per server ------------------------------------------------------------------------------
def _ip_key(address: Any) -> tuple:
    return tuple(int(part) if part.isdigit() else 0 for part in str(address).split("."))


def _kinds(frame: pd.DataFrame, column: str, limit: int) -> dict[str, str]:
    """Per server: 'Linux kernel updates 57 · Linux package updates 210 · 2 more' from the counts per group."""
    counts = frame.groupby(["Device Name", column], sort=False).size().rename("n").reset_index()
    counts = counts.sort_values(["Device Name", "n", column], ascending=[True, False, True], kind="stable")
    out: dict[str, str] = {}
    for server, part in counts.groupby("Device Name", sort=False):
        shown = [f"{name} {int(count):,}" for name, count in zip(part[column].head(limit), part["n"].head(limit))]
        if len(part) > limit:
            shown.append(f"{len(part) - limit} more")
        out[server] = " · ".join(shown)
    return out


SERVER_COLUMNS = ["Server", "Host name", "Environment", "OS", "Vulnerabilities", "Past SLA", "Critical / High",
                  "Fix groups", "Kinds of findings", "MBSS failed", "MBSS families", "CS gaps", "CS controls missing",
                  "Reboot", "Reboot because"]


def server_table(vulns: pd.DataFrame, mbss: pd.DataFrame, cs: pd.DataFrame, devices: pd.DataFrame | None = None,
                 hostnames: dict[str, str] | None = None, kinds: int = 3) -> pd.DataFrame:
    """One row per server of an application: what is open on it in each of the three checks.

    The frames must already be filtered to the application. Servers with nothing open are listed too
    when ``devices`` names them, so the table is the application's complete server list.
    """
    hostnames = hostnames or {}
    vulns, mbss = with_groups(vulns), with_families(mbss)
    known = []
    for frame in (devices, vulns, mbss, cs):
        if frame is not None and not frame.empty:
            part = frame.drop_duplicates("Device Name")
            known.append(pd.DataFrame({
                "Server": part["Device Name"].to_numpy(),
                "Environment": part["Environment"].to_numpy() if "Environment" in part else None,
                "OS": part["OS Family"].to_numpy() if "OS Family" in part else None}))
    if not known:
        return pd.DataFrame(columns=SERVER_COLUMNS)
    # the first frame that knows a server's environment or OS wins
    table = pd.concat(known, ignore_index=True).groupby("Server", sort=False).first().reset_index()
    table["Host name"] = table["Server"].map(lambda server: hostnames.get(server, ""))
    servers = table["Server"]

    def column(values: pd.Series) -> pd.Series:
        return servers.map(values).fillna(0).astype(int)

    def text(values: dict[str, str]) -> pd.Series:
        return servers.map(lambda server: values.get(server, ""))

    if vulns.empty:
        for name in ("Vulnerabilities", "Past SLA", "Critical / High", "Fix groups"):
            table[name] = 0
        table["Kinds of findings"] = ""
    else:
        flags = vulns.assign(
            _late=vulns["SLA Status"].eq("Breached") if "SLA Status" in vulns else False,
            _high=vulns["Severity"].isin(["Critical", "High"]))
        per_server = flags.groupby("Device Name", sort=False).agg(
            n=("Title", "size"), late=("_late", "sum"), high=("_high", "sum"), groups=(GROUP_KEY, "nunique"))
        table["Vulnerabilities"] = column(per_server["n"])
        table["Past SLA"] = column(per_server["late"])
        table["Critical / High"] = column(per_server["high"])
        table["Fix groups"] = column(per_server["groups"])
        table["Kinds of findings"] = text(_kinds(vulns, GROUP, kinds))
    if mbss.empty:
        table["MBSS failed"], table["MBSS families"] = 0, ""
    else:
        table["MBSS failed"] = column(mbss.groupby("Device Name", sort=False).size())
        table["MBSS families"] = text(_kinds(mbss, FAMILY, kinds))
    gaps = {} if cs.empty else {record["Device Name"]: cs_gap_names(record)
                                for record in cs.drop_duplicates("Device Name").to_dict("records")}
    table["CS gaps"] = servers.map(lambda server: len(gaps.get(server, []))).astype(int)
    # One flag per server, from its vulnerabilities, its failed MBSS checks and an obsolete OS in the CS report
    # (the other CS controls need no reboot).
    why = reboot.server_flags(vulns, mbss, cs=cs).set_index("Device Name")["Reboot because"].to_dict()
    table["Reboot"] = servers.map(lambda server: reboot.YES if server in why else reboot.NO)
    table["Reboot because"] = text(why)
    table["CS controls missing"] = servers.map(lambda server: ", ".join(gaps.get(server, [])))
    for name in ("Environment", "OS"):
        table[name] = table[name].astype("object").where(table[name].notna(), "")
    table["_ip"] = servers.map(_ip_key)
    return (table.sort_values(["Past SLA", "Vulnerabilities", "MBSS failed", "_ip"],
                              ascending=[False, False, False, True])[SERVER_COLUMNS].reset_index(drop=True))


# ---- the fix the report already gives ---------------------------------------------------------------
def _version_key(version: str) -> tuple:
    """Order versions by the numbers inside them (4.18.0-553.9 before 4.18.0-553.10)."""
    return tuple((0, int(part)) if part.isdigit() else (1, part) for part in re.split(r"(\d+)", str(version)) if part)


def _cells(line: str) -> list[str]:
    parts = [part.strip() for part in re.split(r"\t+| {2,}", line.strip())]
    return [part for part in parts if part]


def parse_result(text: Any) -> dict[str, list[tuple[str, str, str]] | list[str]]:
    """What one scan result says is installed and what is required.

    packages : (package, installed version, required version) from the Linux package table
    paths    : (path, installed version, required version) from the product path table
    patches  : missing Windows patches (KB numbers)
    """
    found: dict[str, Any] = {"packages": [], "paths": [], "patches": []}
    if text is None or (not isinstance(text, str) and pd.isna(text)):
        return found
    mode = ""
    for line in str(text).splitlines():
        cells = _cells(line)
        if not cells:
            continue
        head = " ".join(cells).casefold().replace("_", " ")
        if head.startswith("package") and "required version" in head:
            mode = "packages"
            continue
        if head.startswith("path") and "required version" in head:
            mode = "paths"
            continue
        if mode and len(cells) >= 3:
            found[mode].append((cells[0], cells[1], cells[2]))
        elif mode and len(cells) < 2:
            mode = ""
    found["patches"] = list(dict.fromkeys(match.upper() for match in _KB.findall(str(text))))
    return found


def _solutions(rows: pd.DataFrame, limit: int) -> list[tuple[str, str, int]]:
    """(finding, the report's solution text, servers) for the findings that touch most servers."""
    if "Solution" not in rows:
        return []
    out = []
    order = rows.groupby("Title")["Device Name"].nunique().sort_values(ascending=False, kind="stable")
    for title, servers in order.head(limit).items():
        text = strip_html(rows.loc[rows["Title"] == title, "Solution"].iloc[0])
        text = "\n".join(dict.fromkeys(line.strip() for line in text.splitlines() if line.strip()))
        if text:
            out.append((str(title), text, int(servers)))
    return out


def _package_manager(rows: pd.DataFrame) -> str:
    systems = " ".join(map(str, rows.get("Operating System", pd.Series(dtype="object")).dropna().unique())).casefold()
    if "suse" in systems:
        return "zypper"
    if not systems or "red hat" not in systems:
        return ""
    versions = set(re.findall(r"red hat enterprise linux(?: server)? (\d+)", systems))
    return "yum" if versions and versions <= {"5", "6", "7"} else "dnf"


def _commands(key: str, packages: pd.DataFrame, rows: pd.DataFrame, most: int = 20) -> list[str]:
    """Package-manager commands for the Linux groups, from the packages the report names."""
    if key not in ("kernel", "linux_packages"):
        return []
    tool = _package_manager(rows)
    if not tool:
        return []
    names = sorted(packages["Package"]) if not packages.empty else []
    if tool == "zypper":
        update = ["sudo zypper refresh", "sudo zypper patch --category security"]
    elif names and len(names) <= most:
        update = [f"sudo {tool} update -y " + " ".join(names)]
    elif key == "kernel":
        update = [f"sudo {tool} update -y 'kernel*'"]
    else:
        update = [f"sudo {tool} update -y --security"]
    if key == "kernel":
        return update + ["sudo reboot", "uname -r    # after the reboot: the new kernel version"]
    check = "sudo zypper ps -s" if tool == "zypper" else "sudo needs-restarting -r"
    return update + [f"{check}    # says whether services or the server still need a restart"]


def report_fix(rows: pd.DataFrame, solutions: int = 3) -> dict[str, Any]:
    """The fix the report itself gives for a group of vulnerability rows (one fix group, any servers).

    packages   : Package, Required version (the highest the report asks for), Servers
    paths      : Path, Installed version, Required version, Servers
    patches    : Patch (KB number), Servers
    advisories : vendor advisory numbers named in the titles
    solutions  : (finding, solution text, servers) for the findings on most servers
    commands   : package-manager commands for the Linux groups, built from the packages above
    """
    empty = {"packages": pd.DataFrame(columns=["Package", "Required version", "Servers"]),
             "paths": pd.DataFrame(columns=["Path", "Installed version", "Required version", "Servers"]),
             "patches": pd.DataFrame(columns=["Patch", "Servers"]), "advisories": [], "solutions": [], "commands": []}
    if rows.empty:
        return empty
    rows = with_groups(rows)
    key = rows[GROUP_KEY].iloc[0]
    packages, paths, patches = [], [], []
    if "Results" in rows:
        parsed = {text: parse_result(text) for text in rows["Results"].dropna().unique()}
        pairs = rows[["Device Name", "Results"]].dropna(subset=["Results"]).drop_duplicates()
        for server, text in zip(pairs["Device Name"], pairs["Results"]):
            result = parsed[text]
            packages += [(server, name, required) for name, _, required in result["packages"]]
            paths += [(server, path, installed, required) for path, installed, required in result["paths"]]
            patches += [(server, patch) for patch in result["patches"]]
    out = dict(empty)

    def newest(frame: pd.DataFrame, by: list[str]) -> pd.Series:
        """The highest required version per group, compared among the different versions only."""
        different = frame.drop_duplicates(by + ["Required version"])
        return different.groupby(by)["Required version"].agg(lambda versions: max(versions, key=_version_key))

    if packages:
        frame = pd.DataFrame(packages, columns=["Server", "Package", "Required version"])
        table = pd.concat([newest(frame, ["Package"]), frame.groupby("Package")["Server"].nunique().rename("Servers")],
                          axis=1).reset_index()
        out["packages"] = table.sort_values(["Servers", "Package"], ascending=[False, True]).reset_index(drop=True)
    if paths:
        frame = pd.DataFrame(paths, columns=["Server", "Path", "Installed version", "Required version"])
        by = ["Path", "Installed version"]
        table = pd.concat([newest(frame, by), frame.groupby(by)["Server"].nunique().rename("Servers")],
                          axis=1).reset_index()
        out["paths"] = table.sort_values(["Servers", "Path"], ascending=[False, True]).reset_index(drop=True)
    if patches:
        frame = pd.DataFrame(patches, columns=["Server", "Patch"])
        out["patches"] = (frame.groupby("Patch")["Server"].nunique().rename("Servers").reset_index()
                          .sort_values(["Servers", "Patch"], ascending=[False, False]).reset_index(drop=True))
    advisories = [match.group(0).upper() for title in rows["Title"].dropna().unique()
                  for match in _ADVISORY.finditer(str(title))]
    out["advisories"] = sorted(set(advisories), key=_version_key, reverse=True)
    out["commands"] = _commands(key, out["packages"], rows)
    # For the Linux groups every advisory's solution reads the same ("refer to the advisory"): the packages are the fix.
    out["solutions"] = _solutions(rows, 1 if out["commands"] else solutions)
    return out


def mbss_fix(rows: pd.DataFrame) -> pd.DataFrame:
    """The baseline's own remediation text per control of one family: Control, Criticality, Servers, Remediation."""
    columns = ["Control", "Criticality", "Servers", "Remediation"]
    if rows.empty:
        return pd.DataFrame(columns=columns)
    grouped = rows.groupby("Control Description", sort=False).agg(
        Criticality=("Criticality", lambda values: _worst(values, SEVERITY_ORDER)),
        Servers=("Device Name", "nunique"),
        Remediation=("Remediation", "first") if "Remediation" in rows else ("Control Description", "first"),
    ).reset_index().rename(columns={"Control Description": "Control"})
    if "Remediation" not in rows:
        grouped["Remediation"] = ""
    grouped["Remediation"] = grouped["Remediation"].map(strip_html)
    return grouped.sort_values(["Servers", "Control"], ascending=[False, True])[columns].reset_index(drop=True)


# ---- what to say about a group ----------------------------------------------------------------------
def _share(part: int, whole: int) -> str:
    return f"{part:,} of {whole:,}" if whole else f"{part:,}"


def group_insights(rows: pd.DataFrame, total_servers: int, fix: dict[str, Any] | None = None) -> list[str]:
    """Plain sentences about one vulnerability group: how wide, how late, what one fix closes."""
    if rows.empty:
        return []
    rows = with_groups(rows)
    servers = int(rows["Device Name"].nunique())
    unique = int(rows["Title"].nunique())
    points = [f"{len(rows):,} open finding(s) from {unique:,} different advisor{'y' if unique == 1 else 'ies'} or "
              f"title{'' if unique == 1 else 's'}, on {_share(servers, total_servers)} server(s)."]
    if "Environment" in rows:
        split = rows.drop_duplicates("Device Name")["Environment"].value_counts()
        points.append("Servers: " + ", ".join(f"{count:,} {name.lower()}" for name, count in split.items()) + ".")
    if "SLA Status" in rows:
        breached = int(rows["SLA Status"].eq("Breached").sum())
        if breached:
            late = int(rows.loc[rows["SLA Status"].eq("Breached"), "Device Name"].nunique())
            points.append(f"{breached:,} finding(s) are past SLA, on {late:,} server(s); the oldest has been open "
                          f"{int(rows['Ageing in Days'].max()):,} days.")
        else:
            points.append("None is past SLA yet.")
    restart = _restart(rows[RESTART])
    hosts = int(rows.loc[rows[RESTART] == HOST, "Device Name"].nunique())
    if restart == HOST:
        points.append(f"{hosts:,} server(s) need a reboot to finish this fix: plan it in a change window.")
    elif restart == SERVICE:
        points.append("The fix needs a service restart, not a reboot.")
    if fix is not None:
        if not fix["packages"].empty and unique > 1:
            points.append(f"One update run closes all {unique:,}: {len(fix['packages']):,} package(s) need a newer "
                          "version.")
        if not fix["patches"].empty:
            newest = fix["patches"]["Patch"].max()
            points.append(f"{len(fix['patches']):,} Windows patch(es) are reported missing; the newest cumulative "
                          f"update (the report names up to {newest}) replaces the older ones.")
        if not fix["paths"].empty:
            points.append(f"The scan found it in {len(fix['paths']):,} installed path(s); each one needs the upgrade.")
    return points


def family_insights(rows: pd.DataFrame, total_servers: int) -> list[str]:
    """Plain sentences about one MBSS control family."""
    if rows.empty:
        return []
    servers, controls = int(rows["Device Name"].nunique()), int(rows["Control Description"].nunique())
    points = [f"{len(rows):,} failed check(s) from {controls:,} control(s), on {_share(servers, total_servers)} "
              "server(s)."]
    if "Criticality" in rows:
        worst = rows["Criticality"].isin(["Critical", "High"])
        if worst.any():
            points.append(f"{int(worst.sum()):,} of them are critical or high.")
    everywhere = rows.groupby("Control Description")["Device Name"].nunique()
    shared = int((everywhere == servers).sum())
    if servers > 1 and shared:
        points.append(f"{shared:,} control(s) fail on every one of these servers: one change, rolled out to all, "
                      "closes them.")
    if "Days Failing" in rows:
        points.append(f"The longest has been failing for {int(rows['Days Failing'].max()):,} days.")
    return points


def kinds_for(rows: Iterable[str]) -> list[str]:
    """The distinct group labels of some titles (used by tests and summaries)."""
    return sorted({kind_of(title)[1] for title in rows})


def server_packages(rows: pd.DataFrame) -> pd.DataFrame:
    """Package, Installed version, Required version for one server's rows of a Linux group."""
    found: dict[str, tuple[str, str]] = {}
    for text in rows.get("Results", pd.Series(dtype="object")).dropna().unique():
        for name, installed, required in parse_result(text)["packages"]:
            known = found.get(name)
            if known is None or _version_key(required) > _version_key(known[1]):
                found[name] = (installed, required)
    return pd.DataFrame([{"Package": name, "Installed version": installed, "Required version": required}
                         for name, (installed, required) in sorted(found.items())],
                        columns=["Package", "Installed version", "Required version"])


# ---- a whole group as one question for the model ----------------------------------------------------
def _most_common(values: pd.Series, default: str = "") -> str:
    counts = values.dropna().value_counts()
    return str(counts.index[0]) if len(counts) else default


def group_finding(application: str, label: str, key: str, rows: pd.DataFrame,
                  fix: dict[str, Any] | None = None, listed: int = 12) -> dict[str, Any]:
    """One vulnerability group of one application, shaped like a finding row, so the remediation agent
    can be asked for one fix for the whole group. A group with a single title is that finding itself."""
    rows = with_groups(rows)
    if rows["Title"].nunique() == 1:
        return rows.sort_values("Ageing in Days", ascending=False).iloc[0].to_dict() if "Ageing in Days" in rows \
            else rows.iloc[0].to_dict()
    fix = fix or report_fix(rows)
    titles = rows.groupby("Title")["Device Name"].nunique().sort_values(ascending=False, kind="stable")
    described = [f"{len(titles):,} findings of the same kind on {rows['Device Name'].nunique():,} server(s). "
                 "The ones on most servers:"]
    described += [f"- {title} ({servers:,} server(s))" for title, servers in titles.head(listed).items()]
    evidence = []
    if not fix["packages"].empty:
        evidence.append("Packages and the version each needs:")
        evidence += [f"{row.Package} -> {row[1]}" for row in fix["packages"].head(40).itertuples(index=False)]
    if not fix["patches"].empty:
        evidence.append("Missing Windows patches: " + ", ".join(fix["patches"]["Patch"].head(30)))
    if not fix["paths"].empty:
        evidence.append("Installed paths (installed -> required):")
        evidence += [f"{row[0]}: {row[1]} -> {row[2]}" for row in fix["paths"].head(25).itertuples(index=False)]
    solution = [fix_text(key, label)] + [text for _, text, _ in fix["solutions"][:2]]
    return {
        "Title": f"{label} · {application}", "Severity": _worst(rows["Severity"], SEVERITY_ORDER),
        "Operating System": _most_common(rows.get("Operating System", pd.Series(dtype="object"))),
        "Applications": application, "Topic": _most_common(rows.get("Topic", pd.Series(dtype="object"))),
        "Related CVEs": "", "Description": "\n".join(described), "Solution": "\n\n".join(solution),
        "Results": "\n".join(evidence),
    }


def family_finding(application: str, family: str, rows: pd.DataFrame, listed: int = 15) -> dict[str, Any]:
    """One MBSS control family of one application, shaped like a failed check, for one hardening answer."""
    if rows["Control Description"].nunique() == 1:
        return rows.iloc[0].to_dict()
    controls = mbss_fix(rows)
    remediation = [family_fix(family)]
    remediation += [f"- {row.Control}: {str(row.Remediation)[:220]}" for row in controls.head(6).itertuples(index=False)]
    return {
        "Qualys Control ID": "family", "Control Description": f"{family} · {application}",
        "Criticality": _worst(rows["Criticality"], SEVERITY_ORDER) if "Criticality" in rows else "",
        "OS Family": _most_common(rows.get("OS Family", pd.Series(dtype="object"))), "Applications": application,
        "RATIONALE": f"{len(controls):,} baseline controls of this family fail on "
                     f"{rows['Device Name'].nunique():,} server(s).",
        "Remediation": "\n".join(remediation),
        "Expected Configuration": "\n".join(f"- {row.Control} ({row.Servers:,} server(s))"
                                            for row in controls.head(listed).itertuples(index=False)),
        "Posture Evidence": "",
    }
