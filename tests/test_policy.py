"""Tests for the deterministic policy engine, classifiers and scope matching."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from atrei.policy import (
    Action,
    ActionClass,
    PolicyContext,
    PolicyEngine,
    ScopeMatcher,
    ScopeSpec,
    Verdict,
    classify_http,
    classify_shell,
    normalize_domain_rule,
)
from atrei.policy.scope import parse_target

NOW = datetime(2026, 12, 25, 12, 0, 0, tzinfo=UTC)


def make_scope(**overrides: object) -> ScopeSpec:
    data: dict[str, object] = {
        "domains": ["example.com", "*.lab.test"],
        "ips": ["10.20.0.0/24"],
        "ports": [80, 443, 8080],
        "excluded_domains": ["secret.lab.test", "*.internal.example.com"],
        "excluded_ips": ["10.20.0.99"],
        "allow_active_checks": True,
    }
    data.update(overrides)
    return ScopeSpec(**data)  # type: ignore[arg-type]


def make_ctx(scope: ScopeSpec | None = None, **overrides: object) -> PolicyContext:
    data: dict[str, object] = {
        "scope": scope or make_scope(),
        "engagement_status": "active",
        "valid_from": NOW - timedelta(days=1),
        "valid_until": NOW + timedelta(days=7),
        "now": NOW,
    }
    data.update(overrides)
    return PolicyContext(**data)  # type: ignore[arg-type]


def evaluate(action: Action, ctx: PolicyContext | None = None):
    return PolicyEngine().evaluate(action, ctx or make_ctx())


# --------------------------------------------------------------------------- verification flow


def test_passive_local_action_requires_no_target() -> None:
    decision = evaluate(Action(tool="jq", action_class=ActionClass.PASSIVE))
    assert decision.verdict == Verdict.ALLOW
    assert decision.rule_id == "action.passive"


def test_read_only_probe_in_scope_allowed() -> None:
    decision = evaluate(
        Action(
            tool="curl",
            action_class=ActionClass.READ_ONLY_PROBE,
            target="https://example.com/path?q=1",
        )
    )
    assert decision.verdict == Verdict.ALLOW
    assert decision.rule_id == "action.read_only"


def test_wildcard_matches_subdomains_but_not_apex() -> None:
    sub = evaluate(
        Action(tool="httpx", action_class=ActionClass.ACTIVE_CHECK, target="https://api.lab.test")
    )
    apex = evaluate(
        Action(tool="httpx", action_class=ActionClass.ACTIVE_CHECK, target="https://lab.test")
    )
    assert sub.verdict == Verdict.ALLOW
    assert apex.verdict == Verdict.DENY
    assert apex.rule_id == "scope.out_of_scope"


def test_exact_domain_does_not_match_subdomain() -> None:
    decision = evaluate(
        Action(
            tool="curl", action_class=ActionClass.READ_ONLY_PROBE, target="https://www.example.com"
        )
    )
    assert decision.verdict == Verdict.DENY
    assert decision.rule_id == "scope.out_of_scope"


def test_scope_is_deny_by_default() -> None:
    decision = evaluate(
        Action(tool="curl", action_class=ActionClass.READ_ONLY_PROBE, target="https://evil.test")
    )
    assert decision.verdict == Verdict.DENY
    assert decision.rule_id == "scope.out_of_scope"


def test_excluded_domain_takes_precedence_over_wildcard() -> None:
    decision = evaluate(
        Action(
            tool="httpx",
            action_class=ActionClass.ACTIVE_CHECK,
            target="https://secret.lab.test",
        )
    )
    assert decision.verdict == Verdict.DENY
    assert decision.rule_id == "scope.out_of_scope"
    assert "excluded" in decision.reason


def test_excluded_wildcard_takes_precedence() -> None:
    scope = make_scope(domains=["*.example.com"], excluded_domains=["*.internal.example.com"])
    allowed = evaluate(
        Action(
            tool="curl", action_class=ActionClass.READ_ONLY_PROBE, target="https://www.example.com"
        ),
        make_ctx(scope),
    )
    denied = evaluate(
        Action(
            tool="curl",
            action_class=ActionClass.READ_ONLY_PROBE,
            target="https://a.internal.example.com",
        ),
        make_ctx(scope),
    )
    assert allowed.verdict == Verdict.ALLOW
    assert denied.verdict == Verdict.DENY


def test_ip_scope_inclusions_and_exclusions() -> None:
    allowed = evaluate(
        Action(tool="nmap", action_class=ActionClass.ACTIVE_CHECK, target="http://10.20.0.5:8080")
    )
    excluded = evaluate(
        Action(tool="nmap", action_class=ActionClass.ACTIVE_CHECK, target="http://10.20.0.99:8080")
    )
    outside = evaluate(
        Action(tool="nmap", action_class=ActionClass.ACTIVE_CHECK, target="http://10.21.0.5:8080")
    )
    assert allowed.verdict == Verdict.ALLOW
    assert excluded.verdict == Verdict.DENY
    assert outside.verdict == Verdict.DENY


@pytest.mark.parametrize(
    "target",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.170.2/v2/credentials",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://100.100.100.200/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://metadata.google.internal./",
        "http://sub.metadata.google.internal/",
        "http://metadata.goog/",
        "http://instance-data/",
    ],
)
def test_metadata_destinations_are_always_blocked_even_if_scoped(target: str) -> None:
    scope = make_scope(
        domains=["metadata.google.internal", "metadata.goog", "instance-data"],
        ips=["169.254.0.0/16", "100.100.0.0/16", "fd00::/8"],
    )
    decision = evaluate(
        Action(tool="curl", action_class=ActionClass.READ_ONLY_PROBE, target=target),
        make_ctx(scope),
    )
    assert decision.verdict == Verdict.DENY
    assert decision.rule_id == "scope.out_of_scope"


def test_always_blocked_ranges_via_matcher() -> None:
    spec = ScopeSpec(ips=["0.0.0.0/8", "224.0.0.0/4", "fe80::/10", "ff00::/8"])
    matcher = ScopeMatcher(spec)
    for host in ("0.0.0.0", "224.0.0.1", "fe80::1", "ff02::1"):
        check = matcher.match_host(host)
        assert not check.allowed, host
        assert "always-blocked" in check.reason


def test_ipv4_mapped_private_address_uses_ipv4_scope() -> None:
    decision = evaluate(
        Action(
            tool="curl",
            action_class=ActionClass.READ_ONLY_PROBE,
            target="http://[::ffff:10.20.0.5]:8080/",
        )
    )
    assert decision.verdict == Verdict.ALLOW


def test_ports_must_be_allowed() -> None:
    allowed = evaluate(
        Action(
            tool="curl",
            action_class=ActionClass.READ_ONLY_PROBE,
            target="https://example.com:8080/",
        )
    )
    denied = evaluate(
        Action(tool="nmap", action_class=ActionClass.ACTIVE_CHECK, target="http://example.com:22")
    )
    assert allowed.verdict == Verdict.ALLOW
    assert denied.verdict == Verdict.DENY
    assert "port 22" in denied.reason


def test_default_ports_are_80_and_443_when_scope_ports_empty() -> None:
    scope = make_scope(ports=[])
    https = evaluate(
        Action(
            tool="curl", action_class=ActionClass.READ_ONLY_PROBE, target="https://example.com/"
        ),
        make_ctx(scope),
    )
    http = evaluate(
        Action(tool="curl", action_class=ActionClass.READ_ONLY_PROBE, target="http://example.com/"),
        make_ctx(scope),
    )
    odd = evaluate(
        Action(
            tool="curl", action_class=ActionClass.READ_ONLY_PROBE, target="http://example.com:8080/"
        ),
        make_ctx(scope),
    )
    assert https.verdict == Verdict.ALLOW
    assert http.verdict == Verdict.ALLOW
    assert odd.verdict == Verdict.DENY


def test_action_port_cannot_override_url_port() -> None:
    decision = evaluate(
        Action(
            tool="curl",
            action_class=ActionClass.READ_ONLY_PROBE,
            target="https://example.com/",
            port=8080,
        )
    )
    assert decision.verdict == Verdict.DENY
    assert "port conflicts" in decision.reason


def test_bare_host_target_uses_action_port() -> None:
    allowed = evaluate(
        Action(tool="nmap", action_class=ActionClass.ACTIVE_CHECK, target="10.20.0.5", port=8080)
    )
    denied = evaluate(
        Action(tool="nmap", action_class=ActionClass.ACTIVE_CHECK, target="10.20.0.5", port=22)
    )
    assert allowed.verdict == Verdict.ALLOW
    assert denied.verdict == Verdict.DENY


def test_idn_domains_are_normalized() -> None:
    scope = make_scope(domains=["bücher.example"], excluded_domains=[], ips=[])
    matcher = ScopeMatcher(scope)
    assert matcher.match_host("BÜCHER.example.").allowed
    assert matcher.check_target("https://xn--bcher-kva.example/book").allowed
    assert normalize_domain_rule("Bücher.Example.") == "xn--bcher-kva.example"


# --------------------------------------------------------------- active / state / approval


def test_active_check_allowed_when_engagement_enables_it() -> None:
    decision = evaluate(
        Action(tool="nuclei", action_class=ActionClass.ACTIVE_CHECK, target="https://example.com")
    )
    assert decision.verdict == Verdict.ALLOW
    assert decision.rule_id == "action.active_check"


def test_active_check_asks_when_not_enabled() -> None:
    scope = make_scope(allow_active_checks=False)
    decision = evaluate(
        Action(tool="nmap", action_class=ActionClass.ACTIVE_CHECK, target="https://example.com"),
        make_ctx(scope),
    )
    assert decision.verdict == Verdict.ASK
    assert decision.rule_id == "action.active_check_approval"
    assert decision.requires_approval


def test_read_only_probe_still_allowed_when_active_checks_disabled() -> None:
    scope = make_scope(allow_active_checks=False)
    decision = evaluate(
        Action(tool="curl", action_class=ActionClass.READ_ONLY_PROBE, target="https://example.com"),
        make_ctx(scope),
    )
    assert decision.verdict == Verdict.ALLOW


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "post"])
@pytest.mark.parametrize(
    "declared",
    [
        ActionClass.PASSIVE,
        ActionClass.READ_ONLY_PROBE,
        ActionClass.ACTIVE_CHECK,
        ActionClass.STATE_CHANGING,
    ],
)
def test_state_changing_methods_always_require_approval(method: str, declared: ActionClass) -> None:
    decision = evaluate(
        Action(
            tool="curl",
            action_class=declared,
            target="https://example.com/api",
            method=method,
        )
    )
    assert decision.verdict == Verdict.ASK
    assert decision.requires_approval
    assert decision.action_class == ActionClass.STATE_CHANGING


def test_state_changing_without_method_requires_approval() -> None:
    decision = evaluate(
        Action(tool="custom", action_class=ActionClass.STATE_CHANGING, target="https://example.com")
    )
    assert decision.verdict == Verdict.ASK
    assert decision.rule_id == "action.state_changing"


def test_get_with_body_is_escalated() -> None:
    classification = classify_http("GET", has_body=True)
    assert classification.action_class == ActionClass.STATE_CHANGING


def test_method_escalation_from_passive_without_target_asks() -> None:
    decision = evaluate(
        Action(
            tool="curl",
            action_class=ActionClass.PASSIVE,
            target="https://example.com",
            method="POST",
        )
    )
    assert decision.verdict == Verdict.ASK


# --------------------------------------------------------------------------- hard prohibitions


@pytest.mark.parametrize(
    "tag",
    [
        "persistence",
        "brute_force",
        "credential_stuffing",
        "password_spray",
        "account_create",
        "account_modification",
        "password_reset",
        "lateral_movement",
        "edr_bypass",
        "webshell",
        "c2",
        "destructive",
        "data_exfiltration",
        "privilege_escalation",
        "prohibited_tool",
        "Persistence",
    ],
)
def test_prohibited_tags_are_always_denied(tag: str) -> None:
    decision = evaluate(Action(tool="custom", action_class=ActionClass.PASSIVE, risk_tags={tag}))
    assert decision.verdict == Verdict.DENY
    assert decision.rule_id == "safety.prohibited_tag"


@pytest.mark.parametrize(
    "tool",
    ["hydra", "hashcat", "john", "msfconsole", "cobaltstrike", "mimikatz", "HYDRA"],
)
def test_prohibited_tools_are_always_denied(tool: str) -> None:
    decision = evaluate(
        Action(
            tool=tool,
            action_class=ActionClass.READ_ONLY_PROBE,
            target="https://example.com",
        )
    )
    assert decision.verdict == Verdict.DENY
    assert decision.rule_id in {"safety.prohibited_tool", "safety.prohibited_tag"}


def test_prohibited_action_class_always_denied() -> None:
    decision = evaluate(
        Action(tool="anything", action_class=ActionClass.PROHIBITED, target="https://example.com")
    )
    assert decision.verdict == Verdict.DENY
    assert decision.rule_id == "safety.prohibited_action"


def test_sqlmap_is_not_in_prohibited_tool_list() -> None:
    # sqlmap is allowed only as a narrowly configured, non-destructive detection tool; the
    # classifier rejects OS shell / file-write flags. (Compromised tools like hydra stay banned.)
    from atrei.policy.constants import PROHIBITED_TOOLS

    assert "sqlmap" not in PROHIBITED_TOOLS


# --------------------------------------------------------------------------- engagement lifecycle


@pytest.mark.parametrize("status", ["draft", "paused", "completed", "archived", "unknown"])
def test_non_active_engagement_denies_everything(status: str) -> None:
    decision = evaluate(
        Action(tool="curl", action_class=ActionClass.READ_ONLY_PROBE, target="https://example.com"),
        make_ctx(engagement_status=status),
    )
    assert decision.verdict == Verdict.DENY
    assert decision.rule_id == "engagement.not_active"


def test_before_valid_from_denied() -> None:
    ctx = make_ctx(valid_from=NOW + timedelta(seconds=1))
    decision = evaluate(
        Action(tool="curl", action_class=ActionClass.READ_ONLY_PROBE, target="https://example.com"),
        ctx,
    )
    assert decision.verdict == Verdict.DENY
    assert decision.rule_id == "engagement.not_yet_valid"


def test_after_valid_until_denied() -> None:
    ctx = make_ctx(valid_until=NOW - timedelta(seconds=1))
    decision = evaluate(
        Action(tool="curl", action_class=ActionClass.READ_ONLY_PROBE, target="https://example.com"),
        ctx,
    )
    assert decision.verdict == Verdict.DENY
    assert decision.rule_id == "engagement.expired"


def test_naive_datetimes_are_treated_as_utc() -> None:
    ctx = make_ctx(
        now=datetime(2026, 12, 25, 12, 0, 0),
        valid_from=datetime(2026, 12, 24, 12, 0, 0),
        valid_until=datetime(2026, 12, 26, 12, 0, 0),
    )
    decision = evaluate(
        Action(tool="curl", action_class=ActionClass.READ_ONLY_PROBE, target="https://example.com"),
        ctx,
    )
    assert decision.verdict == Verdict.ALLOW


# --------------------------------------------------------------------------- target / scope


def test_missing_target_denied_for_non_passive_actions() -> None:
    for action_class in (
        ActionClass.READ_ONLY_PROBE,
        ActionClass.ACTIVE_CHECK,
        ActionClass.STATE_CHANGING,
    ):
        decision = evaluate(Action(tool="curl", action_class=action_class))
        assert decision.verdict == Verdict.DENY
        assert decision.rule_id == "scope.missing_target"


@pytest.mark.parametrize(
    "target",
    [
        "https://user:pass@example.com/",
        "https://user@example.com/",
        "file:///etc/passwd",
        "gopher://example.com/",
        "ftp://example.com/",
        "https://example.com/\nX-Injected: 1",
        "https://example.com/\x00",
        "not a url",
        "https://example.com:99999/",
        "https://example.com:abc/",
        "http://[::1",
    ],
)
def test_malformed_or_dangerous_targets_denied(target: str) -> None:
    decision = evaluate(
        Action(tool="curl", action_class=ActionClass.READ_ONLY_PROBE, target=target)
    )
    assert decision.verdict == Verdict.DENY
    assert decision.rule_id == "scope.out_of_scope"
    assert "invalid target" in decision.reason


def test_invalid_scope_in_context_fails_closed() -> None:
    scope = ScopeSpec(domains=["http://example.com"], allow_active_checks=True)
    decision = evaluate(
        Action(tool="curl", action_class=ActionClass.READ_ONLY_PROBE, target="https://example.com"),
        make_ctx(scope),
    )
    assert decision.verdict == Verdict.DENY
    assert decision.rule_id == "scope.invalid_scope"


def test_invalid_ports_in_scope_fail_closed() -> None:
    scope = ScopeSpec(domains=["example.com"], ports=[0], allow_active_checks=True)
    decision = evaluate(
        Action(tool="curl", action_class=ActionClass.READ_ONLY_PROBE, target="https://example.com"),
        make_ctx(scope),
    )
    assert decision.verdict == Verdict.DENY
    assert decision.rule_id == "scope.invalid_scope"


def test_unknown_risk_tags_are_ignored_for_non_prohibited_action() -> None:
    decision = evaluate(
        Action(
            tool="curl",
            action_class=ActionClass.READ_ONLY_PROBE,
            target="https://example.com",
            risk_tags={"experimental"},
        )
    )
    assert decision.verdict == Verdict.ALLOW


# --------------------------------------------------------------------------- classifiers


def test_classify_http() -> None:
    assert classify_http(None).action_class == ActionClass.READ_ONLY_PROBE
    assert classify_http("get").action_class == ActionClass.READ_ONLY_PROBE
    assert classify_http("HEAD").action_class == ActionClass.READ_ONLY_PROBE
    assert classify_http("OPTIONS").action_class == ActionClass.READ_ONLY_PROBE
    assert classify_http("GET", has_body=True).action_class == ActionClass.STATE_CHANGING
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        assert classify_http(method).action_class == ActionClass.STATE_CHANGING
    assert classify_http("TRACE").action_class == ActionClass.STATE_CHANGING
    assert classify_http("CONNECT").action_class == ActionClass.STATE_CHANGING
    assert classify_http("WEIRD").action_class == ActionClass.STATE_CHANGING


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("ls -la /tmp", ActionClass.PASSIVE),
        ("echo hello | grep h", ActionClass.PASSIVE),
        ("cat /etc/hosts > /dev/null 2>/dev/null", ActionClass.PASSIVE),
        ("true", ActionClass.PASSIVE),
        ("FOO=bar env | sort", ActionClass.PASSIVE),
        ("git status", ActionClass.PASSIVE),
        ("git -C /tmp status", ActionClass.PASSIVE),
        ("git log --oneline -5", ActionClass.PASSIVE),
        ("git push origin main", ActionClass.STATE_CHANGING),
        ("git commit -m test", ActionClass.STATE_CHANGING),
        ("find . -name '*.py'", ActionClass.PASSIVE),
        ("find . -delete", ActionClass.STATE_CHANGING),
        ("sed -n '1,5p' file.txt", ActionClass.PASSIVE),
        ("sed -i 's/a/b/' file.txt", ActionClass.STATE_CHANGING),
        ("sort -o out.txt in.txt", ActionClass.STATE_CHANGING),
        ("curl -sS https://example.com/", ActionClass.ACTIVE_CHECK),
        ("curl -s https://example.com/ | jq .", ActionClass.ACTIVE_CHECK),
        ("curl -I https://example.com/", ActionClass.READ_ONLY_PROBE),
        ("curl --head https://example.com/", ActionClass.READ_ONLY_PROBE),
        ("curl -X POST https://example.com/api", ActionClass.STATE_CHANGING),
        ("curl --request=delete https://example.com/api", ActionClass.STATE_CHANGING),
        ("curl -XPOST https://example.com/api", ActionClass.STATE_CHANGING),
        ("curl --data 'a=1' https://example.com/api", ActionClass.STATE_CHANGING),
        ("curl -o out.html https://example.com/", ActionClass.STATE_CHANGING),
        ("curl -O https://example.com/file", ActionClass.STATE_CHANGING),
        ("wget --spider https://example.com/", ActionClass.READ_ONLY_PROBE),
        ("wget https://example.com/", ActionClass.ACTIVE_CHECK),
        ("wget --post-data='a=1' https://example.com/", ActionClass.STATE_CHANGING),
        ("wget -O out https://example.com/", ActionClass.STATE_CHANGING),
        ("nmap -sV example.com", ActionClass.ACTIVE_CHECK),
        ("nuclei -u https://example.com", ActionClass.ACTIVE_CHECK),
        ("sqlmap -u https://example.com/?id=1 --batch", ActionClass.ACTIVE_CHECK),
        ("dig example.com", ActionClass.PASSIVE),
        ("subfinder -d example.com -silent", ActionClass.PASSIVE),
        ("http GET https://example.com", ActionClass.ACTIVE_CHECK),
        ("http POST https://example.com", ActionClass.STATE_CHANGING),
        ("python3 -c 'print(1)'", ActionClass.STATE_CHANGING),
        ("/usr/bin/python -V", ActionClass.STATE_CHANGING),
        ("bash -c 'echo hi'", ActionClass.STATE_CHANGING),
        ("echo hi > /tmp/out.txt", ActionClass.STATE_CHANGING),
        ("echo $(whoami)", ActionClass.STATE_CHANGING),
        ("echo `id`", ActionClass.STATE_CHANGING),
        ("some-unknown-tool --flag", ActionClass.STATE_CHANGING),
        ("rm file.txt", ActionClass.STATE_CHANGING),
        ("touch newfile", ActionClass.STATE_CHANGING),
        ("mkdir /tmp/x", ActionClass.STATE_CHANGING),
        ("nohup sleep 1", ActionClass.STATE_CHANGING),
        ("", ActionClass.STATE_CHANGING),
        ("sudo ls", ActionClass.PROHIBITED),
        ("rm -rf /", ActionClass.PROHIBITED),
        ("rm -f file", ActionClass.PROHIBITED),
        ("mkfs.ext4 /dev/sda1", ActionClass.PROHIBITED),
        ("dd if=/dev/zero of=/dev/sda", ActionClass.PROHIBITED),
        ("shutdown -h now", ActionClass.PROHIBITED),
        ("useradd attacker", ActionClass.PROHIBITED),
        ("crontab -e", ActionClass.PROHIBITED),
        ("echo key >> ~/.ssh/authorized_keys", ActionClass.PROHIBITED),
        ("sqlmap -u https://example.com/?id=1 --os-shell", ActionClass.PROHIBITED),
        ("sqlmap -u https://example.com/?id=1 --file-write=/tmp/a", ActionClass.PROHIBITED),
        ("nc -e /bin/sh 127.0.0.1 4444", ActionClass.PROHIBITED),
        ("bash -i >& /dev/tcp/127.0.0.1/4444 0>&1", ActionClass.PROHIBITED),
        ("hydra -l admin -P rockyou.txt ssh://example.com", ActionClass.PROHIBITED),
        ("msfconsole -q", ActionClass.PROHIBITED),
        ("mimikatz.exe", ActionClass.PROHIBITED),
    ],
)
def test_classify_shell(command: str, expected: ActionClass) -> None:
    assert classify_shell(command).action_class == expected, command


def test_classifier_attaches_tags() -> None:
    assert "code_execution" in classify_shell("python -c 'print(1)'").risk_tags
    assert "prohibited_tool" in classify_shell("hashcat -m 0 hash.txt").risk_tags
    assert "destructive" in classify_shell("rm -rf build").risk_tags


def test_shell_action_with_prohibited_command_denied_even_with_valid_target() -> None:
    classification = classify_shell("rm -rf /")
    decision = evaluate(
        Action(
            tool="bash",
            action_class=classification.action_class,
            target="https://example.com",
            risk_tags=set(classification.risk_tags),
        )
    )
    assert decision.verdict == Verdict.DENY


def test_shell_state_changing_command_requires_approval() -> None:
    classification = classify_shell("echo hi > /tmp/out.txt")
    decision = evaluate(
        Action(
            tool="bash",
            action_class=classification.action_class,
            target="https://example.com",
            risk_tags=set(classification.risk_tags),
        )
    )
    assert decision.verdict == Verdict.ASK


# --------------------------------------------------------------------------- scope helpers


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("https://example.com/path?x=1#frag", ("example.com", 443)),
        ("http://example.com", ("example.com", 80)),
        ("HTTP://EXAMPLE.COM.:8080/a", ("example.com", 8080)),
        ("example.com", ("example.com", None)),
        ("example.com:8443", ("example.com", 8443)),
        ("https://[::1]:8443/", ("::1", 8443)),
        ("[2001:db8::1]:443", ("2001:db8::1", 443)),
        ("2001:db8::1", ("2001:db8::1", None)),
        ("https://bücher.example/", ("xn--bcher-kva.example", 443)),
        ("http://[::ffff:10.0.0.1]/", ("10.0.0.1", 80)),
    ],
)
def test_parse_target_valid(target: str, expected: tuple[str, int | None]) -> None:
    assert parse_target(target) == expected


@pytest.mark.parametrize(
    "target",
    [
        "",
        "   ",
        "http://",
        "https:///path",
        "ftp://example.com",
        "http://user:pass@example.com/",
        "http://example.com:0/",
        "http://example.com:65536/",
        "http://example.com:abc/",
        "http://[::1",
        "http://[::1]extra",
        "http://exa mple.com/",
        "http://example.com/\x07",
        "http://example.com/\n",
    ],
)
def test_parse_target_invalid(target: str) -> None:
    with pytest.raises(ValueError):
        parse_target(target)


def test_parse_target_conflicting_ports() -> None:
    with pytest.raises(ValueError):
        parse_target("https://example.com:8443/", port_hint=443)
    with pytest.raises(ValueError):
        parse_target("example.com:8443", port_hint=443)
    with pytest.raises(ValueError):
        parse_target("https://example.com/", port_hint=8080)
    assert parse_target("https://example.com:8443/", port_hint=8443) == ("example.com", 8443)
    assert parse_target("example.com", port_hint=8443) == ("example.com", 8443)


@pytest.mark.parametrize(
    "rule",
    [
        "",
        "   ",
        "*",
        "*.",
        "a.*.example.com",
        "exa mple.com",
        "http://example.com",
        "example.com/path",
        "example.com:443",
        "user@example.com",
        "-bad.example.com",
        "bad-.example.com",
        "a..example.com",
        "1.2.3.4",
        "127.0.0.1",
        ("a" * 64) + ".example.com",
    ],
)
def test_normalize_domain_rule_rejects_invalid(rule: str) -> None:
    with pytest.raises(ValueError):
        normalize_domain_rule(rule)


def test_normalize_domain_rule_accepts_valid() -> None:
    assert normalize_domain_rule("Example.COM.") == "example.com"
    assert normalize_domain_rule("*.Example.com") == "*.example.com"
    assert normalize_domain_rule("xn--bcher-kva.example") == "xn--bcher-kva.example"


def test_scope_matcher_rejects_invalid_ip_entries() -> None:
    with pytest.raises(ValueError):
        ScopeMatcher(ScopeSpec(ips=["not-an-ip"]))
    with pytest.raises(ValueError):
        ScopeMatcher(ScopeSpec(ports=[70000]))
