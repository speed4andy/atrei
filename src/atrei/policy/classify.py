"""Deterministic classifiers for shell commands and HTTP calls.

The classifier maps a proposed action to an :class:`ActionClass` and risk tags. It is
deliberately conservative: anything unknown becomes ``state_changing`` (requires approval) and
anything matching a prohibited capability is hard-denied by the policy engine.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from atrei.policy.constants import PROHIBITED_TOOLS
from atrei.policy.models import ActionClass, worst_class


@dataclass(frozen=True)
class ShellClassification:
    action_class: ActionClass
    risk_tags: frozenset[str] = field(default_factory=frozenset)
    reason: str = ""


_SEGMENT_SPLIT = re.compile(r"\s*(?:&&|\|\||[;|\n])\s*")
_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PYTHON_BIN = re.compile(r"^python(?:\d+(?:\.\d+)?)?$")

_PROHIBITED_RULES: list[tuple[re.Pattern[str], str, str]] = [
    (
        re.compile(r"\brm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+)", re.IGNORECASE),
        "destructive",
        "recursive or forced file deletion",
    ),
    (
        re.compile(
            r"\b(?:mkfs(?:\.\w+)?|wipefs|shred|fdisk|parted)\b"
            r"|\bdd\s+if=\S+"
            r"|\bdd\b[^\n]*\bof=/dev/"
            r"|\btruncate\s+-s\s*0\b",
            re.IGNORECASE,
        ),
        "destructive",
        "disk or data destruction",
    ),
    (
        re.compile(r"\b(?:shutdown|reboot|halt|poweroff)\b", re.IGNORECASE),
        "destructive",
        "system shutdown or reboot",
    ),
    (
        re.compile(
            r"\b(?:useradd|adduser|usermod|userdel|groupadd|groupmod|groupdel|passwd|chpasswd|visudo)\b",
            re.IGNORECASE,
        ),
        "account_modification",
        "account or privilege modification",
    ),
    (
        re.compile(
            r"\b(?:crontab|systemctl\s+(?:enable|start)|launchctl\s+(?:load|bootstrap)|schtasks)\b",
            re.IGNORECASE,
        ),
        "persistence",
        "persistence mechanism",
    ),
    (
        re.compile(r"(?:authorized_keys|/etc/sudoers)", re.IGNORECASE),
        "persistence",
        "SSH access or sudoers modification",
    ),
    (
        re.compile(
            r"\bsqlmap\b[^\n]*(?:--os-shell|--os-pwn|--os-cmd|--file-write|--file-dest|--sql-shell|--os-smbrelay)",
            re.IGNORECASE,
        ),
        "destructive",
        "sqlmap command execution or file-write flags",
    ),
    (
        re.compile(r"\b(?:nc|ncat|netcat)\b[^\n]*\s-e\s", re.IGNORECASE),
        "c2",
        "netcat command execution",
    ),
    (re.compile(r"/dev/tcp/", re.IGNORECASE), "c2", "reverse shell via /dev/tcp"),
    (
        re.compile(
            r"\b(?:hydra|medusa|ncrack|hashcat|mimikatz|responder|bettercap|"
            r"impacket-secretsdump|evil-winrm|cobaltstrike|msfconsole|msfvenom)\b",
            re.IGNORECASE,
        ),
        "prohibited_tool",
        "credential-cracking, exploitation or C2 tooling",
    ),
]

_PASSIVE_COMMANDS = frozenset(
    {
        "base64",
        "basename",
        "cat",
        "comm",
        "column",
        "cut",
        "date",
        "diff",
        "dirname",
        "echo",
        "false",
        "file",
        "grep",
        "head",
        "hostname",
        "id",
        "jq",
        "ls",
        "nl",
        "printf",
        "pwd",
        "realpath",
        "rg",
        "seq",
        "sleep",
        "sort",
        "stat",
        "strings",
        "tail",
        "test",
        "tr",
        "true",
        "uname",
        "uniq",
        "wc",
        "which",
        "xxd",
        "awk",
    }
)
_DNS_COMMANDS = frozenset({"dig", "nslookup", "host", "whois", "subfinder", "amass", "dnsx"})
_ACTIVE_COMMANDS = frozenset(
    {
        "bbot",
        "dalfox",
        "dirb",
        "feroxbuster",
        "ffuf",
        "gobuster",
        "gospider",
        "hakrawler",
        "httpx",
        "jwt_tool",
        "katana",
        "kiterunner",
        "masscan",
        "naabu",
        "nikto",
        "nmap",
        "nuclei",
        "sqlmap",
        "tlscheck",
        "wafw00f",
        "whatweb",
        "wpscan",
    }
)
_WRITE_COMMANDS = frozenset(
    {
        "chgrp",
        "chmod",
        "chown",
        "cp",
        "dd",
        "gzip",
        "gunzip",
        "install",
        "kill",
        "ln",
        "mkdir",
        "mkfifo",
        "mv",
        "patch",
        "pkill",
        "rm",
        "rmdir",
        "rsync",
        "scp",
        "tar",
        "tee",
        "truncate",
        "unzip",
        "zip",
    }
)
_INTERPRETERS = frozenset(
    {
        "bash",
        "dash",
        "fish",
        "ksh",
        "lua",
        "node",
        "nodejs",
        "osascript",
        "perl",
        "php",
        "powershell",
        "pwsh",
        "ruby",
        "sh",
        "zsh",
    }
)
_GIT_PASSIVE = frozenset(
    {"blame", "describe", "diff", "log", "ls-files", "rev-parse", "show", "status"}
)
_CURL_STATE_FLAGS = frozenset(
    {
        "-d",
        "-F",
        "-O",
        "-T",
        "-o",
        "--data",
        "--data-ascii",
        "--data-binary",
        "--data-raw",
        "--data-urlencode",
        "--form",
        "--form-string",
        "--json",
        "--output",
        "--remote-name",
        "--remote-name-all",
        "--upload-file",
    }
)
_CURL_READ_FLAGS = frozenset({"-I", "--head"})


def _has_file_redirect(segment: str) -> bool:
    for match in re.finditer(r"\d*>>?(?!&)", segment):
        tail = segment[match.end() :].lstrip()
        if tail.startswith("/dev/null"):
            continue
        return True
    return False


def _classify_curl(tokens: list[str]) -> ShellClassification:
    method: str | None = None
    for index, token in enumerate(tokens):
        if token in {"-X", "--request"} and index + 1 < len(tokens):
            method = tokens[index + 1].upper()
        elif token.startswith("--request="):
            method = token.split("=", 1)[1].upper()
        elif token.startswith("-X") and len(token) > 2:
            method = token[2:].upper()
    if method in {"POST", "PUT", "PATCH", "DELETE"}:
        return ShellClassification(ActionClass.STATE_CHANGING, frozenset(), f"curl {method}")
    if any(
        token in _CURL_STATE_FLAGS or token.startswith("--data") or token.startswith("--form")
        for token in tokens
    ):
        return ShellClassification(
            ActionClass.STATE_CHANGING, frozenset(), "curl upload or file write"
        )
    if any(token in _CURL_READ_FLAGS or token.startswith("--head") for token in tokens):
        return ShellClassification(ActionClass.READ_ONLY_PROBE, frozenset(), "curl HEAD request")
    return ShellClassification(ActionClass.ACTIVE_CHECK, frozenset(), "curl request")


def _classify_wget(tokens: list[str]) -> ShellClassification:
    data_flags = ("--post-data", "--post-file", "--body-data", "--body-file")
    if any(
        token in data_flags
        or any(token.startswith(flag + "=") for flag in data_flags)
        or token.startswith("--method=")
        for token in tokens
    ):
        return ShellClassification(ActionClass.STATE_CHANGING, frozenset(), "wget POST data")
    if any(
        token in {"-O", "--output-document", "--method"}
        or token.startswith(("-O", "--output-document=", "--method="))
        for token in tokens
    ):
        return ShellClassification(ActionClass.STATE_CHANGING, frozenset(), "wget file output")
    if "--spider" in tokens:
        return ShellClassification(ActionClass.READ_ONLY_PROBE, frozenset(), "wget spider")
    return ShellClassification(ActionClass.ACTIVE_CHECK, frozenset(), "wget request")


def _classify_git(args: list[str]) -> ShellClassification:
    subcommand: str | None = None
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in {"-C", "-c", "--git-dir", "--work-tree"}:
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        subcommand = arg
        break
    if subcommand in _GIT_PASSIVE:
        return ShellClassification(ActionClass.PASSIVE, frozenset(), f"git {subcommand}")
    return ShellClassification(
        ActionClass.STATE_CHANGING, frozenset(), f"git {subcommand or 'command'}"
    )


def _classify_segment(segment: str) -> ShellClassification | None:
    text = segment.strip()
    if not text:
        return None
    tokens = text.split()
    while tokens and _ENV_ASSIGN.match(tokens[0]):
        tokens.pop(0)
    if not tokens:
        return ShellClassification(ActionClass.PASSIVE, frozenset(), "environment assignment")

    while tokens and tokens[0] in {"env", "command"}:
        tokens.pop(0)
        while tokens and _ENV_ASSIGN.match(tokens[0]):
            tokens.pop(0)
    if not tokens:
        return ShellClassification(ActionClass.PASSIVE, frozenset(), "environment dump")

    if tokens[0] in {"sudo", "doas"}:
        return ShellClassification(
            ActionClass.PROHIBITED, frozenset({"privilege_escalation"}), "privilege wrapper"
        )
    if tokens[0] in {"nohup", "nice", "time"}:
        return ShellClassification(ActionClass.STATE_CHANGING, frozenset(), f"{tokens[0]} wrapper")

    cmd = tokens[0].rsplit("/", 1)[-1].lower()
    args = tokens[1:]

    if cmd in PROHIBITED_TOOLS:
        return ShellClassification(
            ActionClass.PROHIBITED, frozenset({"prohibited_tool"}), f"prohibited tool {cmd}"
        )
    if cmd in _INTERPRETERS or _PYTHON_BIN.match(cmd):
        return ShellClassification(
            ActionClass.STATE_CHANGING,
            frozenset({"code_execution"}),
            f"interpreter {cmd}",
        )
    if cmd in _PASSIVE_COMMANDS:
        extra_tags: frozenset[str] = frozenset()
        if cmd == "sort" and any(a == "-o" or a.startswith("--output") for a in args):
            return ShellClassification(ActionClass.STATE_CHANGING, frozenset(), "sort output file")
        if cmd == "find" and any(
            a in {"-delete", "-exec", "-execdir", "-ok", "-okdir"} or a.startswith("-fprint")
            for a in args
        ):
            return ShellClassification(
                ActionClass.STATE_CHANGING, frozenset(), "find write or exec action"
            )
        return ShellClassification(ActionClass.PASSIVE, extra_tags, f"local read-only {cmd}")
    if cmd == "find":
        if any(
            a in {"-delete", "-exec", "-execdir", "-ok", "-okdir"} or a.startswith("-fprint")
            for a in args
        ):
            return ShellClassification(
                ActionClass.STATE_CHANGING, frozenset(), "find write or exec action"
            )
        return ShellClassification(ActionClass.PASSIVE, frozenset(), "local read-only find")
    if cmd == "sed":
        if any(
            a == "-i" or a.startswith("-i") or a == "--in-place" or a.startswith("--in-place=")
            for a in args
        ):
            return ShellClassification(ActionClass.STATE_CHANGING, frozenset(), "sed in-place edit")
        return ShellClassification(ActionClass.PASSIVE, frozenset(), "local read-only sed")
    if cmd in _DNS_COMMANDS:
        return ShellClassification(ActionClass.PASSIVE, frozenset(), f"DNS lookup {cmd}")
    if cmd in _ACTIVE_COMMANDS:
        return ShellClassification(ActionClass.ACTIVE_CHECK, frozenset(), f"scanner {cmd}")
    if cmd == "curl":
        return _classify_curl(args)
    if cmd == "wget":
        return _classify_wget(args)
    if cmd == "http":
        if any(a.upper() in {"POST", "PUT", "PATCH", "DELETE"} for a in args):
            return ShellClassification(
                ActionClass.STATE_CHANGING, frozenset(), "httpie state-changing request"
            )
        return ShellClassification(ActionClass.ACTIVE_CHECK, frozenset(), "httpie request")
    if cmd == "git":
        return _classify_git(args)
    if cmd in _WRITE_COMMANDS:
        return ShellClassification(
            ActionClass.STATE_CHANGING, frozenset(), f"file or process write {cmd}"
        )
    if cmd in {
        "docker",
        "podman",
        "systemctl",
        "service",
        "launchctl",
        "ssh",
        "scp",
        "sftp",
        "telnet",
    }:
        return ShellClassification(
            ActionClass.STATE_CHANGING, frozenset(), f"sensitive command {cmd}"
        )
    return ShellClassification(
        ActionClass.STATE_CHANGING, frozenset({"unknown_command"}), f"unknown command {cmd}"
    )


def classify_shell(command: str) -> ShellClassification:
    """Classify a shell command string conservatively."""
    if not command or not command.strip():
        return ShellClassification(ActionClass.STATE_CHANGING, frozenset(), "empty command")

    for pattern, tag, reason in _PROHIBITED_RULES:
        if pattern.search(command):
            return ShellClassification(
                ActionClass.PROHIBITED, frozenset({tag}), f"prohibited: {reason}"
            )

    tags: set[str] = set()
    if "$(" in command or "`" in command:
        tags.add("command_substitution")

    classes: list[ActionClass] = []
    reasons: list[str] = []
    for raw_segment in _SEGMENT_SPLIT.split(command):
        segment = raw_segment.strip()
        if not segment:
            continue
        result = _classify_segment(segment)
        if result is None:
            continue
        segment_class = result.action_class
        segment_tags = set(result.risk_tags)
        if segment_class == ActionClass.PASSIVE and (
            _has_file_redirect(segment) or "$(" in segment or "`" in segment
        ):
            segment_class = ActionClass.STATE_CHANGING
            segment_tags.add("shell_redirection")
        if segment_class == ActionClass.PASSIVE and ">" in segment and segment_tags:
            segment_class = ActionClass.STATE_CHANGING
        classes.append(segment_class)
        tags.update(segment_tags)
        if result.reason:
            reasons.append(result.reason)

    overall = worst_class(classes)
    if ("$(" in command or "`" in command) and overall not in {
        ActionClass.PROHIBITED,
        ActionClass.STATE_CHANGING,
    }:
        overall = ActionClass.STATE_CHANGING
    if overall == ActionClass.PROHIBITED and not any(c == ActionClass.PROHIBITED for c in classes):
        # Prohibited only if a specific segment actually returned prohibited.
        overall = ActionClass.STATE_CHANGING
    summary = ", ".join(dict.fromkeys(reasons)) or "shell command"
    return ShellClassification(overall, frozenset(tags), summary)


def classify_http(method: str | None, *, has_body: bool = False) -> ShellClassification:
    """Classify an HTTP request by method and body presence."""
    verb = (method or "GET").strip().upper() or "GET"
    if verb in {"GET", "HEAD", "OPTIONS"}:
        if has_body:
            return ShellClassification(
                ActionClass.STATE_CHANGING, frozenset(), f"HTTP {verb} with body"
            )
        return ShellClassification(ActionClass.READ_ONLY_PROBE, frozenset(), f"HTTP {verb}")
    if verb in {"POST", "PUT", "PATCH", "DELETE"}:
        return ShellClassification(ActionClass.STATE_CHANGING, frozenset(), f"HTTP {verb}")
    return ShellClassification(
        ActionClass.STATE_CHANGING, frozenset(), f"HTTP {verb} (non-standard)"
    )
