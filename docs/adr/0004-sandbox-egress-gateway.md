# 0004 — Per-run sandbox network with a scope-enforcing egress gateway

- **Status:** accepted (M1)
- **Date:** 2026-12-25

## Context

M1 runs real scanners (`curl`, `dig`, `nmap`, `httpx`, `katana`, `subfinder`). The policy engine
decides whether a task may start, but a scanner process could still connect anywhere if the
container simply had a normal bridge network: a redirect, a DNS rebinding, an IPv6-mapped address
or a crafted target could escape the engagement scope. Prompt-injection or a compromised binary
must not be able to turn a scan into out-of-scope traffic.

We need network-layer enforcement that is independent of the tool and of any LLM, runs with the
Docker CLI already required by the project (no extra daemon or SDK), is auditable, and can be
tested end-to-end on a laptop.

## Decision

Each run gets its own Docker network topology and a dedicated gateway container:

1. **Per-run internal network** (`atrei-run-<id>-int`, `--internal`): only the run's gateway and
   worker containers are attached. Worker containers have no route off this network — no NAT, no
   host DNS, no internet.
2. **Egress gateway container** (`atrei-gateway:local`): started first on the internal network,
   attached to the shared outbound bridge `atrei-egress` only after it passes its health check.
   It runs as a non-root user with a read-only root filesystem, dropped capabilities and resource
   limits.
3. **Worker containers** (`atrei-worker:local`): one throw-away container per task, no network
   except the run's internal network and `--dns <gateway-ip>`. Non-root, read-only root FS,
   `no-new-privileges`, `--cap-drop ALL`, memory/CPU/PID limits, `noexec` tmpfs for scratch. The
   runner sends one JSON task on stdin; the worker maps a logical tool name to a fixed absolute
   binary and never uses a shell.
4. **Gateway services**:
   - **DNS resolver** (UDP + TCP 53): answers only `A`/`AAAA` for names allowed by the gateway
     policy (in-scope domains or explicitly configured passive sources). Out-of-scope names get
     `NXDOMAIN`, other query types `NOTIMP`. Resolved addresses are validated (always-blocked
     metadata/loopback ranges, exclusions, private addresses only when covered by an in-scope IP
     range) before an answer is returned.
   - **HTTP proxy** (port 3128): plain HTTP forwarding for `GET`/`HEAD`/`OPTIONS` only, no request
     bodies, bounded response size/time; `CONNECT` tunnels for HTTPS/other TCP with byte and idle
     limits. Every request is checked before connecting: engagement status and validity window,
     scope domain + port, DNS resolution, then resolved-IP validation. Connections are pinned to
     the validated IP (no second resolution → no rebinding). Denials return JSON with
     `blocked_by_atrei_gateway` and a stable `rule` id.
   - **Decision log**: append-only JSONL (`egress.jsonl`) with one line per allow/deny decision.
     The runner imports it into `egress_decisions` at finalization; the API and console show it
     per run.
5. **Rate limiting**: a shared token-bucket in the gateway enforces the engagement's
   `rate_limit_rps` for both DNS and proxy traffic and returns `429` / `REFUSED` on bursts.
6. **Gateway policy** (`src/atrei/gateway/policy.py`) is separate from the Docker plumbing: it
   re-uses `ScopeMatcher` and `ALWAYS_BLOCKED_NETWORKS`, additionally always blocks loopback
   (`127.0.0.0/8`, `::1/128`) because the gateway itself could reach loopback, and treats passive
   recon sources (e.g. `crt.sh` for `subfinder`) as an explicit, port-80/443-only, public-IP-only
   exception.
7. **Fail closed**: if the gateway does not become healthy, the run fails and all containers and
   networks are removed. A run with no tasks or a failed task is finalized deterministically;
   results and egress decisions are imported before the run is marked terminal with the
   `run.finished` audit event.

## Consequences

- Scope enforcement does not depend on the scanner: even a tool that ignores proxy environment
  variables cannot reach anywhere directly because its container has no external route. The
  Docker E2E suite proves this with a direct-connect probe.
- `nmap`'s native `--proxies` option does not cover the port scan itself, so the worker image
  ships `proxychains-ng` and the `nmap-proxied` wrapper routes `connect()` calls through the
  gateway's HTTP `CONNECT` tunnel; every port is still validated by the gateway.
- Outbound HTTP goes through the gateway's own TCP stack, so the target sees the gateway's egress
  address rather than the worker.
- The gateway is intentionally narrow: read-only methods only, no request bodies, fixed timeouts
  and caps. State-changing requests remain outside automatic recon (human approval / future
  milestones).
- Requires a working Docker daemon (Docker Desktop, Colima or compatible). `atrei runtime build`
  builds both images, `atrei runtime status` checks readiness, and `POST /api/v1/runs` returns
  `503` with an actionable message when the runtime is not ready.
- Each run starts a small gateway container and creates/removes one network; this costs about a
  second per run, acceptable for a local single-operator tool.
