# 0006 — Agent runtime: the LLM proposes, policy and approvals decide, the sandbox executes

- **Status:** accepted (M3)
- **Date:** 2026-12-25

## Context

M1 executes fixed recon plans; M2 turns their output into evidence-backed findings. The product
brief also asks for an ARTEX-class autonomous loop: a goal goes in, an LLM plans, workers act and a
reporter summarizes. ARTEX-class tools in the wild fail dangerously here: they put safety in the
prompt, let model output call tools directly, auto-approve invasive actions and leave no trace of
what was intended versus what actually ran. A model can be prompt-injected by a hostile web page
or simply hallucinate; either way it must not be able to exceed the engagement scope or execute an
action the operator did not allow.

Budget abuse is the second risk: an adversarial target or a looping agent must not burn unbounded
LLM spend or tool calls.

## Decision

1. **Deterministic pipeline around the model.**
   `queued → planning → [awaiting_approval] → running → reporter → succeeded | failed | cancelled | budget_exhausted`.
   - **Planner** (LLM profile) receives the engagement scope, the fixed sandbox catalog and the
     operator goal, and must return a strict JSON plan of `{tool, target, rationale}` steps. Its
     output is parsed defensively (code fences / embedded JSON tolerated, invalid output fails the
     run with `plan.invalid`).
   - **Policy engine** evaluates every proposed step in code. Steps are normalized with the same
     `build_invocation` builders the runner uses. Tools outside the catalog or engagement
     `allowed_tools` are denied (`plan.unsupported_tool`), invalid targets are denied
     (`plan.invalid_target`), duplicate steps are denied, and scope/validity rules apply as in M0.
     `DENY` steps are recorded and never executed.
   - **Approvals**: `ASK` steps become pending `agent_approvals` (exact action: tool, target,
     action class, rationale; TTL = min(24 h, engagement validity)). The run pauses in
     `awaiting_approval` before *any* step executes until every pending approval is decided by an
     operator (`POST /api/v1/approvals/{id}/decision`, `atrei approvals approve|deny`).
     Approve/deny is audited and appended to the run timeline; expired approvals skip the step.
     Nothing runs without a decision.
   - **Execution**: allowed and operator-approved steps run sequentially in the existing sandbox
     through `RunManager` — one short internal recon run per step, created with
     `allow_ask=True, approved=True` only when an approval was granted (and re-checked at runtime:
     an approved task may pass an `ASK` verdict, never a `DENY` verdict). Every step therefore
     gets the M1 network isolation, egress gateway, rate limits and the M2 evidence/finding
     analyzers. Internal runs are visible in `runs` and audited (`run.started/finished`).
     `agent_steps.run_id/task_id` link the intended plan to the executed task (dual view).
   - **Reporter** (LLM profile) receives statistics and the step results; tool output is wrapped as
     explicit untrusted data. Its plain-text summary is stored in `agent_runs.result`. If the
     reporter call fails (all profiles down, invalid config, budget), a deterministic fallback
     summary is generated and the run still completes.
2. **LLM provider abstraction** (`src/atrei/llm/`):
   - `LLMProvider` implementations for **OpenAI**, **Anthropic**, **Ollama**, **OpenAI-compatible**
     endpoints (custom `base_url`) and a deterministic offline **mock** provider (scriptable in
     tests; default mock plan uses only the `ALLOWED_TOOLS/URLS/IPS/MAX_STEPS` lines in the prompt
     — a read-only `curl` probe and a safe `nmap` step).
   - Profiles (`llm_profiles`) store provider, model, optional base URL, pricing per 1k tokens,
     limits, priority, enabled flag and the API key **Fernet-encrypted at rest** with a local
     32-byte key in `<data_dir>/llm.key` (mode `0600`). The API returns only `has_api_key` and a
     4-character hint; keys never appear in responses, logs, errors or audit details.
   - `LLMRouter` loads enabled profiles dynamically, tries the named profile first (planner/
     reporter) and fails over through the remaining enabled profiles ordered by priority; without
     an explicit profile the start profile rotates round-robin. Every failed attempt is recorded
     in the timeline (`llm.called` / `llm.failed`, including attempt log without secrets). No
     enabled profile → run creation is rejected with `422`.
3. **Budgets on by default, fail closed** (`agent_runs.budget`, `agent_runs.usage`):
   `max_tokens` 12 000, `max_cost_usd` 1.0, `max_wall_seconds` 600, `max_tool_calls` 8,
   `max_steps` 8 (validated ranges in API and service). Checked before and after every LLM call and
   before every step; exceeding any limit or the wall clock aborts with `budget_exhausted` and an
   explanatory error, never continuing "just one more step". Token and cost pricing come from the
   profile's `input_cost_per_1k` / `output_cost_per_1k`.
4. **Persistence** (migration `0004_m3_agent_runtime`): `llm_profiles`, `agent_runs`, `agent_steps`,
   `agent_approvals`, `agent_events` (append-only timeline of plan, LLM calls, step/approval/budget
   events), plus `run_tasks.approval_granted` for operator-approved `ASK` steps.
   API writes are audited: `llm_profile.created/updated/deleted`, `agent_run.created`,
   `agent_run.cancel_requested`, `approval.approved/denied`; the runtime records
   `agent_run.started/finished` (steps, tokens, cost, tool calls).
5. **Cancellation**: `POST /api/v1/agent-runs/{id}/cancel` (or `atrei agent cancel`) marks the run,
   cancels the active internal sandbox run if any, expires pending approvals, skips
   pending/awaiting steps and finalizes as `cancelled`; the thread checks the flag between phases
   and steps.
6. **API / CLI / console**:
   - `/api/v1/llm/profiles` (CRUD, secrets hidden), `/api/v1/agent-runs` (create, list, detail,
     cancel), `/api/v1/approvals` (list, get, decide).
   - CLI: `atrei llm list|add|remove` (`--api-key-env` reads keys from the environment),
     `atrei agent start|list|show|cancel`, `atrei approvals list|approve|deny`. The CLI waits until
     the run pauses for approval or reaches a terminal state, so no thread is abandoned when the
     process exits.
   - Console **Agent** page: LLM profile manager (add with provider/model/base URL/key/priority,
     enable/disable, delete), new-run form (active engagement, planner/reporter profile, goal,
     budgets), run list with polling, detail with usage-vs-budget cards, pending approval cards
     (approve/deny with note), steps table (verdict, status, linked sandbox run, error), reporter
     summary and timeline, cancel button; Czech + English strings.

## Consequences

- A prompt-injected or hallucinating model can at worst propose bad steps; steps outside the
  catalog/scope are denied in code and `ASK` steps wait for a human. Tool output is always data,
  never instructions, and the policy layer remains authoritative.
- The planner can only choose from the existing sandbox catalog; the agent does not get a broader
  capability set than a recon run. Agent-created findings/evidence are the same objects shown on
  the Findings page and in reports.
- Each executed step creates a short internal run (gateway + worker), which costs a few seconds;
  plans are capped (`max_steps`, default 8) and tool calls by budget. Internal runs are visible in
  the runs list and audit trail rather than hidden.
- With all steps denied or failed the behaviour is explicit: all-denied plans complete as
  `succeeded` with a summary noting the denials and no executed steps; any failed executed step
  finalizes the run as `failed` while still producing the reporter summary.
- `worker_profile` is accepted and stored for forward compatibility but M3 executes deterministic
  tool steps (no free-form worker LLM loop); per-step tool output summaries and the planner's
  rationales are the only model inputs besides the goal.
- The mock provider makes the whole loop testable and demoable offline; real providers are
  exercised in unit tests through mocked HTTP transports.
