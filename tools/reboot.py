"""Does the fix need the server to reboot? One flag per finding, rolled up to one flag per server.

The reports almost never say so in words, so the flag comes from what the fix is, in this order
(the first rule that applies gives the reason):

Vulnerabilities
1. the kind of fix, from the title: a kernel update, an operating system or hypervisor upgrade, a
   Windows update;
2. the packages the scan result lists: the kernel, or one of the packages Red Hat's own
   ``needs-restarting -r`` treats as needing a reboot (glibc, systemd, dbus, linux-firmware, microcode);
3. the report's description or solution saying it in words ("restart the computer", "a reboot");
4. a stored AI recommendation for the finding that says a host reboot is needed.
Everything else is "No": at most a service restart.

MBSS
1. a separate partition (/tmp, /var, /home ...) has to be created;
2. SELinux is disabled: switching it on relabels the file system at the next boot;
3. a kernel boot parameter (grub), FIPS mode, or a Windows setting that only takes effect at start-up;
4. the baseline's remediation text saying it in words;
5. a stored AI recommendation that says a host reboot is needed.

CS controls: onboarding a control installs an agent or changes a setting and needs no reboot. The one
exception is "Supported OS" (the report says "Obsolete OS: Yes"): closing it is an operating system upgrade.

Plain pandas, no Streamlit. ``tools/grouping`` uses the flag for its Restart column, and the fix
schedule uses it to say which servers restart.
"""
from __future__ import annotations

import re
from typing import Any, Iterable

import pandas as pd

YES, NO = "Yes", "No"
REBOOT, REASON = "Reboot", "Reboot Reason"

# Title kinds (tools/grouping.KINDS) whose fix always ends in a reboot.
KIND_REASON = {
    "kernel": "Kernel update: the new kernel runs only after a reboot",
    "eol_os": "Operating system upgrade",
    "windows": "Windows update: installed at restart",
    "hypervisor": "Hypervisor patch: the host restarts",
}
CS_OS_CONTROL = "Supported OS"                      # tools/data_loader.CS_CONTROLS
CS_OS_REASON = "Obsolete operating system: the upgrade ends in a reboot"
CORE_REASON = "Core system package ({name}): a reboot loads it everywhere"
TEXT_REASON = "The report says a restart is needed"
AI_REASON = "The stored AI recommendation says a host reboot is needed"

# What `needs-restarting -r` (dnf-utils / yum-utils) treats as needing a reboot, plus the boot chain.
_CORE = r"(?:glibc|systemd|dbus(?:-broker|-daemon)?|linux-firmware|microcode_ctl|grub2|shim)"
_CORE_TITLE = re.compile(rf"\bupdate for {_CORE}\b", re.IGNORECASE)
_CORE_PACKAGE = re.compile(rf"(?m)^\s*({_CORE})(?:-[a-z0-9_+.\-]*)?[\t ]+\S+[\t ]+\S+")
_KERNEL_PACKAGE = re.compile(r"(?m)^\s*kernel(?:-[a-z0-9_+.\-]*)?[\t ]+\S+[\t ]+\S+")
_PACKAGE_TABLE = re.compile(r"package\s+installed[ _]version\s+required[ _]version", re.IGNORECASE)

_SAYS_REBOOT = re.compile(
    r"\breboot(?:ed|ing|s)?\b|"
    r"\brestart(?:ed|ing)? (?:of )?(?:the |your |this )?(?:computer|system|server|machine|host|operating system|device|node)\b|"
    r"\b(?:computer|system|server|machine|host) (?:must|needs to|should|has to|will need to) be restarted\b|"
    r"\b(?:system|computer|server) restart\b",
    re.IGNORECASE)
_NO_REBOOT = re.compile(
    r"\b(?:no|not|without|doesn'?t|does not|don'?t|do not|never)\b[^.\n]{0,40}\b(?:reboot|restart)|"
    r"\b(?:reboot|restart)[^.\n]{0,25}\b(?:is|are) not (?:required|needed|necessary)|"
    r"\bauto-?restart\b|system-initiated restart|after a restart|until .{0,30}restart|causes? .{0,30}restart",
    re.IGNORECASE)
_TAG = re.compile(r"<[^>]+>")

# ---- MBSS -------------------------------------------------------------------------------------------
_PARTITION = re.compile(r"status of the '?(/[\w/]*)'? ?partition'? (?:setting )?in the '?/etc/fstab|"
                        r"separate partition|status of the '(/[\w/]*) partition' setting", re.IGNORECASE)
_MOUNT_OPTION = re.compile(r"\b(?:nodev|nosuid|noexec|mount option)", re.IGNORECASE)
_SELINUX = re.compile(r"\bselinux\b", re.IGNORECASE)
_DISABLED = re.compile(r"\bdisabled\b", re.IGNORECASE)
_BOOT_PARAMETER = re.compile(r"\bgrub\b.*\b(?:audit|kernel|parameter|cmdline)|\baudit=1\b|audit_backlog_limit|"
                             r"\bfips\b|kernel (?:boot|command.line) parameter|nx/xd", re.IGNORECASE)
_WINDOWS_AT_BOOT = re.compile(r"\bsmb ?v?1\b|runasppl|lsa protection|credential guard|virtualization.based|"
                              r"device guard|secure boot|\bsehop\b|structured exception|boot-start driver",
                              re.IGNORECASE)
MBSS_REASONS = {
    "partition": "A separate partition has to be created: downtime and a reboot",
    "selinux": "SELinux is disabled: switching it on relabels the files at the next boot",
    "boot": "A boot-time setting: it takes effect at the next start",
    "windows": "This Windows setting takes effect only after a restart",
}


def says_reboot(text: Any) -> bool:
    """Whether a piece of report text says, in words, that the machine has to restart."""
    if text is None or (not isinstance(text, str) and pd.isna(text)):
        return False
    plain = _TAG.sub(" ", str(text))
    for sentence in re.split(r"(?<=[.!?])\s+|\n", plain):
        if _SAYS_REBOOT.search(sentence) and not _NO_REBOOT.search(sentence):
            return True
    return False


def result_reason(text: Any) -> str:
    """The reason a scan result gives for a reboot ('' when it gives none): kernel or core packages."""
    if text is None or (not isinstance(text, str) and pd.isna(text)):
        return ""
    text = str(text)
    if not _PACKAGE_TABLE.search(text):
        return ""
    if _KERNEL_PACKAGE.search(text):
        return KIND_REASON["kernel"]
    core = _CORE_PACKAGE.search(text)
    return CORE_REASON.format(name=core.group(1)) if core else ""


def title_reason(title: Any) -> str:
    """The reason a finding's title gives for a reboot ('' when it gives none)."""
    from tools import grouping   # grouping uses this module too

    text = str(title or "")
    key = grouping.kind_of(text)[0]
    if key in KIND_REASON:
        return KIND_REASON[key]
    core = _CORE_TITLE.search(text)
    if core:
        name = re.search(_CORE, core.group(0), re.IGNORECASE).group(0)
        return CORE_REASON.format(name=name)
    return ""


def _mapped(series: pd.Series, function) -> pd.Series:
    """``function`` of every value, worked out once per different value."""
    known = {value: function(value) for value in series.dropna().unique()}
    return series.map(known)


def flag_vulnerabilities(vulns: pd.DataFrame, ai_host: Iterable[str] = ()) -> pd.DataFrame:
    """Reboot (Yes / No) and Reboot Reason for every vulnerability row, index-aligned with ``vulns``.

    ``ai_host`` are finding titles whose stored AI recommendation says a host reboot is needed.
    """
    if vulns.empty:
        return pd.DataFrame({REBOOT: pd.Series(dtype="object"), REASON: pd.Series(dtype="object")}, index=vulns.index)
    reason = _mapped(vulns["Title"], title_reason).fillna("")
    if "Results" in vulns:
        from_result = _mapped(vulns["Results"], result_reason).fillna("")
        reason = reason.where(reason.ne(""), from_result)
    said = pd.Series(False, index=vulns.index)
    for column in ("Solution", "Description"):
        if column in vulns:
            said |= _mapped(vulns[column], says_reboot).fillna(False).astype(bool)
    reason = reason.where(reason.ne("") | ~said, TEXT_REASON)
    wanted = set(ai_host)
    if wanted:
        reason = reason.where(reason.ne("") | ~vulns["Title"].isin(wanted), AI_REASON)
    return pd.DataFrame({REBOOT: reason.ne("").map({True: YES, False: NO}), REASON: reason}, index=vulns.index)


def control_reason(description: Any, remediation: Any = "", evidence: Any = "", os_family: Any = "") -> str:
    """The reason one failed MBSS check needs a reboot ('' when it needs none)."""
    text = str(description or "")
    windows = "windows" in str(os_family or "").casefold()
    if not windows and _PARTITION.search(text) and not _MOUNT_OPTION.search(text):
        return MBSS_REASONS["partition"]
    if not windows and _SELINUX.search(text) and _DISABLED.search(str(evidence or "")):
        return MBSS_REASONS["selinux"]
    if not windows and _BOOT_PARAMETER.search(text):
        return MBSS_REASONS["boot"]
    if windows and _WINDOWS_AT_BOOT.search(text):
        return MBSS_REASONS["windows"]
    return TEXT_REASON if says_reboot(remediation) else ""


def flag_mbss(mbss: pd.DataFrame, ai_host: Iterable[str] = ()) -> pd.DataFrame:
    """Reboot (Yes / No) and Reboot Reason for every failed MBSS check, index-aligned with ``mbss``.

    ``ai_host`` are control descriptions whose stored AI recommendation says a host reboot is needed.
    """
    if mbss.empty:
        return pd.DataFrame({REBOOT: pd.Series(dtype="object"), REASON: pd.Series(dtype="object")}, index=mbss.index)

    def column(name: str) -> pd.Series:
        return mbss[name].astype("string").fillna("") if name in mbss else pd.Series("", index=mbss.index, dtype="string")

    description, remediation, os_family = column("Control Description"), column("Remediation"), column("OS Family")
    # The evidence only matters for SELinux (is it disabled?), so it is read for those rows alone.
    selinux = description.str.contains(_SELINUX)
    disabled = pd.Series("", index=mbss.index, dtype="string")
    if selinux.any() and "Posture Evidence" in mbss:
        found = mbss.loc[selinux, "Posture Evidence"].astype("string").fillna("").str.contains(_DISABLED)
        disabled.loc[found[found].index] = "disabled"
    keys = pd.DataFrame({"d": description, "r": remediation, "e": disabled, "o": os_family})
    known = {row: control_reason(*row) for row in keys.drop_duplicates().itertuples(index=False, name=None)}
    reason = pd.Series([known[row] for row in keys.itertuples(index=False, name=None)], index=mbss.index)
    wanted = set(ai_host)
    if wanted:
        reason = reason.where(reason.ne("") | ~description.isin(wanted), AI_REASON)
    return pd.DataFrame({REBOOT: reason.ne("").map({True: YES, False: NO}), REASON: reason}, index=mbss.index)


def with_flags(frame: pd.DataFrame, kind: str, ai_host: Iterable[str] = ()) -> pd.DataFrame:
    """``frame`` with the Reboot and Reboot Reason columns (unchanged when it already has them)."""
    if frame.empty or REBOOT in frame.columns:
        return frame
    flags = flag_mbss(frame, ai_host) if kind == "mbss" else flag_vulnerabilities(frame, ai_host)
    return frame.assign(**{REBOOT: flags[REBOOT], REASON: flags[REASON]})


def _short(reason: str) -> str:
    return reason.split(":")[0].split(" (")[0]


def cs_reboot_servers(cs: pd.DataFrame | None) -> set[str]:
    """Servers the CS report lists with an obsolete operating system (the only CS gap that ends in a reboot)."""
    column = f"{CS_OS_CONTROL} State"
    if cs is None or cs.empty or column not in cs:
        return set()
    return set(cs.loc[cs[column].isin(["Gap", "Partial"]), "Device Name"])


def server_flags(vulns: pd.DataFrame, mbss: pd.DataFrame, most: int = 3,
                 cs: pd.DataFrame | None = None) -> pd.DataFrame:
    """One row per server that needs a reboot: Device Name, Reboot because (the different reasons, shortened),
    and from which check the need comes. A server that is not listed needs none."""
    parts = []
    obsolete = sorted(cs_reboot_servers(cs))
    if obsolete:
        parts.append(pd.DataFrame({"Device Name": obsolete, "why": _short(CS_OS_REASON), "check": "CS controls"}))
    for label, frame, kind in (("Vulnerabilities", vulns, "vulnerabilities"), ("MBSS", mbss, "mbss")):
        if frame is None or frame.empty:
            continue
        flagged = with_flags(frame, kind)
        flagged = flagged[flagged[REBOOT] == YES]
        if not flagged.empty:
            parts.append(pd.DataFrame({"Device Name": flagged["Device Name"].to_numpy(),
                                       "why": flagged[REASON].map(_short).to_numpy(), "check": label}))
    if not parts:
        return pd.DataFrame(columns=["Device Name", "Reboot because", "Reboot from"])
    rows = pd.concat(parts, ignore_index=True)
    counts = rows.groupby(["Device Name", "why"], sort=False).size().rename("n").reset_index()
    counts = counts.sort_values(["Device Name", "n", "why"], ascending=[True, False, True], kind="stable")
    because = counts.groupby("Device Name", sort=False)["why"].agg(
        lambda reasons: "; ".join(list(reasons)[:most]) + (f"; {len(reasons) - most} more" if len(reasons) > most else ""))
    checks = rows.drop_duplicates(["Device Name", "check"]).groupby("Device Name", sort=False)["check"].agg(" + ".join)
    return pd.DataFrame({"Reboot because": because, "Reboot from": checks}).reset_index()


def servers_needing_reboot(vulns: pd.DataFrame, mbss: pd.DataFrame, cs: pd.DataFrame | None = None) -> set[str]:
    """Servers where at least one open finding ends in a reboot: a vulnerability, a failed MBSS check or an
    obsolete operating system. The same servers ``server_flags`` lists, without the reasons."""
    servers = cs_reboot_servers(cs)
    for frame, kind in ((vulns, "vulnerabilities"), (mbss, "mbss")):
        if frame is None or frame.empty:
            continue
        flagged = with_flags(frame, kind)
        servers |= set(flagged.loc[flagged[REBOOT] == YES, "Device Name"].dropna())
    return servers
