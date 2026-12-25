# ATREI 1.0 launch kit

Copy-paste announcement texts for the 1.0 release. All links point to the public repository,
release and package registries.

- Repository: <https://github.com/speed4andy/atrei>
- Release: <https://github.com/speed4andy/atrei/releases/tag/v1.0.0>
- PyPI: <https://pypi.org/project/atrei/>
- Container images: `ghcr.io/speed4andy/atrei/worker:1.0.0`, `ghcr.io/speed4andy/atrei/gateway:1.0.0`

**One-liner:** ATREI is a self-hosted pentest tool for authorized web & network security
assessments — an AI agent proposes the steps, real recon tools run in isolated Docker sandboxes,
and every finding is backed by redacted, hash-verified evidence.

**Boilerplate:** ATREI combines `curl`, `httpx`, `dig`, `katana`, `nuclei`, `nmap` and `subfinder`
behind a deterministic policy engine and a scope-enforcing egress gateway. An LLM agent
(OpenAI / Anthropic / Ollama / OpenAI-compatible / offline mock) can plan an assessment from a
plain-language goal, while operator approvals and fail-closed token/cost/time budgets keep it
under control. Findings carry CWE and CVSS, `verified` requires linked proof evidence, and reports
come in Czech/English HTML+JSON plus SARIF 2.1.0, Markdown and JSON. Local-first (single
`127.0.0.1:8787` server, SQLite), MIT licensed, no lab mode — no brute force, credential attacks
or destructive actions.

---

## X / Twitter thread

**1/** I built ATREI 1.0 — a self-hosted pentest tool for authorized web & network assessments.

An AI agent plans the work, real recon tools run in Docker sandboxes behind a scope-aware egress
gateway, and every finding comes with redacted, hash-verified evidence.

https://github.com/speed4andy/atrei

**2/** What it does:
- curl/httpx header & cookie checks
- katana bounded crawl
- safe nuclei templates (.env, .git/config, directory listing)
- dig + nmap TCP connect on allowed ports
- LLM agent (OpenAI/Anthropic/Ollama/compatible/mock) with approvals + budgets

**3/** Safe by design:
- policy engine in code says ALLOW/ASK/DENY — the LLM only proposes
- workers have no direct route out; DNS pinning + metadata/loopback blocking
- `verified` needs linked proof evidence; evidence is redacted before hashing
- CS/EN reports, SARIF export, OAST + retest

**4/** Install (source or PyPI):
`pip install atrei` → `atrei runtime build` → `atrei serve`

Or pull `ghcr.io/speed4andy/atrei/worker:1.0.0` + `ghcr.io/speed4andy/atrei/gateway:1.0.0`.

MIT. Use only on systems you own or are explicitly authorized to test. Feedback welcome!

---

## LinkedIn (English)

**I just released ATREI 1.0 — a self-hosted pentest tool for authorized web & network security
assessments.**

ATREI runs real reconnaissance and safe-active tools (`curl`, `httpx`, `dig`, `katana`, `nuclei`,
`nmap`, `subfinder`) inside isolated Docker sandboxes behind a scope-enforcing egress gateway. An
AI agent can plan an assessment from a plain-language goal — but it only proposes: a deterministic
policy engine decides ALLOW/ASK/DENY, sensitive steps wait in an approval queue, and fail-closed
budgets cap tokens, cost, time and tool calls.

What makes it different from a chat wrapper around scanners:
• evidence is redacted before hashing and verified by SHA-256
• `verified` findings require linked proof evidence (CWE + CVSS)
• reports in Czech and English (HTML/JSON) plus SARIF 2.1.0, Markdown and JSON exports
• coverage ledger with OpenAPI import, safe OAST tokens and one-click retest
• local-first: one loopback server, SQLite, MIT

No brute force, no credential attacks, no destructive actions — ATREI is built for authorized work
only.

Install: `pip install atrei` or clone the repo, then `atrei runtime build` and `atrei serve`.
Docker images: `ghcr.io/speed4andy/atrei/worker:1.0.0` and `ghcr.io/speed4andy/atrei/gateway:1.0.0`.

🔗 https://github.com/speed4andy/atrei

#cybersecurity #pentesting #appsec #security #aiagents #opensource

---

## Reddit (r/netsec, r/AskNetsec, r/cybersecurity)

**Title:** ATREI 1.0 – self-hosted pentest tool with an AI agent in a policy-governed sandbox

**Body:**

Hi all, I've been building ATREI, a local-first pentest platform for authorized assessments, and
1.0 is out (MIT, open source).

What it is: you define an engagement with an authorization record, scope, allowed tools and ports;
ATREI runs real tools (`curl`, `httpx`, `dig`, `katana`, `nuclei`, `nmap`, `subfinder`) in hardened
Docker workers behind a scope-aware egress gateway. An AI agent can plan the assessment from a
goal and execute allowed steps in the same sandbox.

Design choices people here may care about:
- Policy is code, not prompt: every step gets ALLOW/ASK/DENY before it runs; ASK steps pause for
  operator approval.
- Egress gateway enforces scope after DNS resolution with pinning, blocks metadata/loopback, rate
  limits and logs every decision.
- Evidence is redacted before hashing; findings become `verified` only with linked proof evidence.
- Bundled nuclei templates are limited to three benign GET checks; no brute force, credential
  attacks, persistence or destructive actions exist in the tool.
- Reports: Czech/English HTML+JSON, SARIF 2.1.0, Markdown, JSON.

Quick start: `pip install atrei` or clone https://github.com/speed4andy/atrei → `atrei runtime
build` → `atrei serve` (http://127.0.0.1:8787). LLM providers: OpenAI, Anthropic, Ollama,
OpenAI-compatible, or an offline mock.

Obviously use it only on systems you own or have written permission to test. Happy to get feedback
on the policy rules, gateway model or anything you'd add next.

(Full disclosure: this is my own project.)

---

## Hacker News – Show HN

**Title:** Show HN: ATREI – self-hosted pentest tool with a policy-governed AI agent

**Text:**

ATREI (https://github.com/speed4andy/atrei) is a local-first pentest tool for authorized web and
network assessments. It runs curl, httpx, dig, katana, a few safe nuclei templates, and nmap
through an egress gateway that enforces engagement scope after DNS resolution, with metadata and
loopback always blocked.

The agent part: an LLM planner (OpenAI/Anthropic/Ollama/compatible/mock) proposes steps, a
deterministic policy engine evaluates each as ALLOW/ASK/DENY, ASK steps wait for operator
approval, and fail-closed budgets cap tokens, cost, time and tool calls. Workers run in isolated
Docker containers with a read-only rootfs and no direct network route.

I kept the scanner surface deliberately small: no brute force, no credential attacks, no
exploitation. Findings carry CWE/CVSS and only become "verified" with linked proof evidence
(redacted before hashing). Reports are Czech/English HTML+JSON plus SARIF/Markdown/JSON.

Python 3.12+, React console, CLI, SQLite, MIT. Install with `pip install atrei` or from source.
I'd like feedback on the safety model and on what recon/analysis capability would be worth adding
without crossing into exploitation.

---

## Czech – LinkedIn / Root.cz / komunity

**ATREI 1.0 — self-hosted pentest nástroj pro autorizované testování webů a sítí**

ATREI je lokální open-source platforma (MIT, Python + React) na autorizované bezpečnostní
testování. Do engagementu zadáte autorizaci, rozsah, povolené porty a nástroje; ATREI pak pouští
reálné nástroje (`curl`, `httpx`, `dig`, `katana`, `nuclei`, `nmap`, `subfinder`) v Docker
sandboxech za scope-aware egress gatewayí.

AI agent (OpenAI / Anthropic / Ollama / kompatibilní / offline mock) navrhne kroky z cíle, ale
nerozhoduje: deterministický policy engine každý krok vyhodnotí ALLOW/ASK/DENY, citlivé kroky
čekají na schválení operátorem a budgety (tokeny, cena, čas, počet kroků) jsou fail-closed.

Co z toho vyleze:
- důkazy se před hashováním redigují a ověřují SHA-256,
- `verified` nález vzniká jen s propojeným proof důkazem (CWE + CVSS),
- reporty česky i anglicky (HTML/JSON), exporty SARIF 2.1.0, Markdown a JSON,
- coverage ledger s importem OpenAPI, bezpečné OAST tokeny a retest po opravě,
- bezpečné šablony nuclei jen na `.env`, `.git/config` a directory listing; žádný brute force,
  credential útoky ani destruktivní akce.

Instalace: `pip install atrei` (nebo klon repa), `atrei runtime build`, `atrei serve` →
http://127.0.0.1:8787. Docker image: `ghcr.io/speed4andy/atrei/worker:1.0.0` a
`ghcr.io/speed4andy/atrei/gateway:1.0.0`.

Používejte jen na systémy, které vlastníte nebo na které máte výslovné povolení.

🔗 https://github.com/speed4andy/atrei

---

## Where to post (and house rules)

- **Show HN** – post on a weekday morning US time; answer comments for a few hours.
- **Reddit** – r/netsec (check their self-promotion rules first; be transparent it is your
  project), r/AskNetsec, r/cybersecurity, r/selfhosted, r/homelab.
- **LinkedIn / X / Mastodon** – short thread above; pin the post.
- **Czech** – LinkedIn, Root.cz (diskuze/blog), případně komunity kolem Kyberbezpečnosti.
- **Directories** – awesome-pentest / awesome-security lists (via PR), Product Hunt, Lobsters.
- **GitHub** – repo description, topics, README and release notes are already filled in.

**House rules:** disclose that it is your project, never encourage scanning third-party systems,
and always state that ATREI is for authorized testing only. Keep it factual – no claims of "full
automation" or "replaces pentesters".
