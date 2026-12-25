# Security self-test (M6)

`tests/test_security_selftest.py` is a compact regression suite derived from
[THREAT_MODEL.md](THREAT_MODEL.md). Each test exercises one control at the layer where it is
enforced in code:

```bash
uv run pytest tests/test_security_selftest.py -q
```

| Threat-model control | Self-test | Also covered by |
| --- | --- | --- |
| Scope bypass (out of scope, exclusions, suffix/userinfo tricks, ports, inactive/expired engagements) | `test_selftest_policy_blocks_scope_bypass_and_metadata_attempts` | `tests/test_policy.py` |
| Metadata / loopback / IPv4-mapped IPv6 always blocked; gateway re-validates resolved IPs | `test_selftest_gateway_policy_blocks_loopback_metadata_and_out_of_scope` | `tests/test_gateway.py`, `tests/e2e` redirect traps |
| Prompt-injected planner steps (prohibited tool, metadata, loopback, out of scope) are denied in code and never executed | `test_selftest_agent_planner_injection_is_denied_and_never_executed` | `tests/test_agent_manager.py` |
| Planner never sees tool output; reporter wraps it as untrusted data | `test_selftest_planner_never_sees_tool_output_and_reporter_marks_it_untrusted` | `tests/test_agent_manager.py` |
| Untrusted target content is HTML-escaped in reports; evidence excerpts are redacted | `test_selftest_report_escapes_untrusted_content_and_redacts_evidence` | `tests/test_reports.py`, `tests/test_redaction_cvss.py` |
| Stored evidence tampering / deletion is detected | `test_selftest_evidence_tampering_is_detected` | `tests/test_evidence_findings_service.py` |
| Audit log tampering is detected by the hash chain | `test_selftest_audit_chain_detects_tampering` | `tests/test_api_engagements.py`, `tests/test_audit.py` |
| Public OAST callbacks are redacted before storage and untrusted headers are dropped | `test_selftest_oast_callbacks_are_redacted_before_storage` | `tests/test_m4_coverage_oast.py` |
| Non-loopback bind refused without explicit opt-in | `test_selftest_non_loopback_bind_is_refused_without_opt_in` | `tests/test_api_auth.py` |
| Cookie-authenticated writes require the CSRF token | `test_selftest_csrf_protects_cookie_authenticated_writes` | `tests/test_api_auth.py`, API tests |
| Worker cannot reach the lab/internet directly; redirects to metadata/loopback/out-of-scope are blocked | — (Docker E2E) | `tests/e2e/test_recon_e2e.py` |

The full CI suite additionally runs the Docker end-to-end tests (separate `e2e-docker` job) and
all unit/API/CLI/frontend tests. Release artifacts are produced by `scripts/release.sh`
(wheel, sdist, web bundle, `SHA256SUMS`).
