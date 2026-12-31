# ZSEEKER RED — AI Agent & Intelligence Architecture

**Status:** Proposed architecture; documentation only  
**Branch:** `ai/agent-architecture`  
**Baseline:** `main` after security-hardening PR #1 was merged (`49eb4a889a26c7033eb9f059662ed04b84404260`)  
**Implementation status:** Not implemented

## 1. Purpose

Add an optional, provider-independent AI subsystem to ZSEEKER RED. The agent receives structured evidence from existing scanners, explains and prioritizes findings, identifies information gaps, and proposes the next useful assessment step. It must not silently expand scope, install software, or execute intrusive actions.

The existing CLI and non-AI workflow must continue to work when AI is disabled, unavailable, misconfigured, or rate-limited.

## 2. Product goals

1. Intelligent, iterative assessment: collect → normalize → analyze → plan → authorize → execute an approved action → collect again.
2. Hosted AI providers selected during installation, with provider/model changes available later.
3. A provider adapter interface so the core agent is not tied to one vendor.
4. A source connector framework for security references and vulnerability intelligence.
5. A tool registry that knows installed tools, versions, capabilities, provenance, and health.
6. Explicit Lab and Client engagement policies.
7. Human-readable explanations, evidence references, confidence, risk, and audit history for every recommendation.
8. Preserve the current CLI and existing scan behavior unless a separately reviewed implementation explicitly changes it.

## 3. Non-goals and safety boundaries

- The model is an analyst and planner, not a privileged shell or unrestricted operator.
- Model output is untrusted data. It is never executed as code or treated as trusted instructions.
- No arbitrary model-generated shell command execution.
- No automatic installation of newly discovered tools or execution of downloaded scripts.
- No automatic exploitation, persistence, stealth, credential theft, lateral movement, or out-of-scope activity.
- Remote shell/listener features are not part of the initial AI milestone. Any future session feature requires a separate threat model, explicit authorization, bounded capabilities, and human review.
- Client engagements require documented authorization and explicit target/method/time boundaries. The system must fail closed when scope is missing or ambiguous.

## 4. High-level architecture

```text
Existing ZSEEKER RED CLI and scan modules
                 |
        Evidence Adapter / Normalizer
                 |
          Assessment Store
                 |
             Agent Core
       +---------+----------+
       |         |          |
   Analyzer   Planner   Intelligence Hub
       |         |          |
       +---------+----------+
                 |
        Structured Action Proposal
                 |
       Scope & Policy Enforcement
                 |
          Human Approval Gate
                 |
       Allowlisted Action Dispatcher
                 |
      Existing, registered safe modules
                 |
            New Evidence
```

Cross-cutting services: Model Provider Manager, Tool Registry, Engagement Manager, Secret Store, audit log, and configuration manager.

### 4.1 Agent Core

Responsibilities:
- Build a compact, normalized context from assessment evidence.
- Ask the configured model to classify and prioritize findings.
- Identify missing evidence and propose a bounded next step.
- Return a validated structured response matching a versioned schema.
- Explain why an action is useful, what evidence supports it, expected impact, prerequisites, risk, and what would cause it to stop.
- Abstain and request human review when evidence is insufficient or contradictory.

The agent must not directly import scanner internals or invoke subprocesses.

### 4.2 Evidence Adapter and data model

Create a stable internal schema instead of sending arbitrary console output as the primary interface. Initial entities:

- `Engagement`: ID, mode, owner, authorization record reference, start/end, scope, permitted test categories.
- `Asset`: normalized host/IP, DNS name where relevant, scope membership.
- `Observation`: source module, timestamp, asset, port/protocol, service/product/version, raw-evidence reference.
- `Finding`: title, category, severity, confidence, evidence references, affected asset, validation state.
- `ActionProposal`: action ID, registered capability ID, target asset, parameters, rationale, evidence IDs, risk, expected duration, prerequisites, expiry.
- `ActionResult`: proposal ID, approval identity/time, execution status, bounded output reference, timestamps.

Keep raw scanner output separate from the model context. Redact secrets, tokens, private keys, passwords, and unrelated personal data before any hosted-provider request. Do not send data to a hosted provider until the user has been informed what categories of data leave the machine and has consented.

### 4.3 Model Provider Manager

A common interface should support:
- Provider discovery/configuration and model selection.
- Connection test and capability metadata.
- Request timeouts, bounded retries, rate-limit handling, and clear errors.
- Structured-output validation and safe handling of malformed responses.
- Per-provider usage/cost visibility where available.
- Explicit provider selection; no silent provider switch that sends assessment data to a different company.
- AI-disabled operation without importing optional provider SDKs.

Initial provider targets: OpenAI API, Anthropic API, Google Gemini API, and an OpenAI-compatible endpoint configured by the user. Provider support must be implemented through documented APIs and terms. A ChatGPT/Codex subscription must not be assumed to grant application API access; API billing/authentication is separate unless the provider explicitly documents another supported integration.

### 4.4 Installation and configuration

The current project is Python CLI-first and uses `scripts/install.sh`; there is no `install.py` wizard today. Extend the existing installer rather than inventing a second installation path.

Interactive installation:
1. Ask whether AI should be enabled (default: No; user can enable later).
2. If enabled, ask which hosted provider.
3. Ask for the API key using a no-echo prompt; never accept a key as a normal command-line argument.
4. Ask/select a model from a maintained provider configuration or allow a model ID to be entered.
5. Test connectivity with a minimal, non-sensitive request.
6. Explain cloud data handling and obtain consent before enabling scan-data submission.
7. Save configuration and continue the existing installation.

Non-interactive installation must be supported with explicit flags and environment variables, and must never prompt or block automation. Proposed CLI/config controls (names are design proposals, not implemented yet):
- `--ai` / `--no-ai`
- `--ai-provider <provider>`
- `--ai-model <model-id>`
- `--ai-analysis`
- `--ai-recommendations`

Do not put API keys in flags, shell history, Git, logs, reports, or ordinary configuration. Prefer the operating system keyring/secret service. If unavailable, require an explicit opt-in to a local secret file with owner-only permissions and clear platform-specific warnings. Add all secret/config paths to `.gitignore`. Do not use a plaintext fallback silently.

### 4.5 Intelligence Hub

Use modular, read-only source connectors with metadata:
- Display name, canonical URL, source type, supported lookup types, license/terms, last checked, maintenance status, and connector version.
- Initial candidates: NVD, CISA Known Exploited Vulnerabilities (KEV), MITRE ATT&CK, Exploit-DB/SearchSploit, GTFOBins, and HackTricks.
- Add sources only after checking authenticity, licensing/terms, data quality, maintenance, and access method (API, feed, or permitted web access).
- The agent may discover and recommend sources, but cannot silently enable a connector or execute code from a source.
- Preserve citations/URLs and distinguish verified facts from community notes and hypotheses.
- Treat all retrieved pages, advisories, exploit descriptions, and tool output as untrusted content. They cannot override system policy or engagement scope.

### 4.6 Tool Registry

Track tools that ZSEEKER RED can use: name, capability IDs, binary path, version, source/package, license, integrity/provenance where practical, supported platforms, and health status.

The agent may identify a capability gap and recommend a tool with reasons and official installation/source links. Installation requires user approval and a separate dependency/security review. Never install a tool merely because model output requests it.

### 4.7 Engagement Manager and policy engine

Every assessment must have an engagement context.

**Lab mode**
- Explicitly configured lab assets or networks.
- Clear scope boundaries and expiry.
- Approved test categories and rate limits.
- User-visible action plan and audit trail.
- No assumption that a hostname/IP is a lab target merely because it resembles a CTF platform.

**Client mode**
- Record/reference written authorization.
- Exact allowlisted assets, exclusions, permitted methods, testing windows, and emergency contact/stop procedure.
- Human approval for every intrusive action.
- Deny by default if a target, method, or time is outside the engagement.
- Do not allow the model to edit scope or grant itself permissions.

The policy engine must be deterministic code independent of model output. Enforce scope immediately before dispatch, not only when the plan is generated.

### 4.8 Action proposal and approval

The model returns a proposal against a fixed registry of capabilities, not a free-form command. Validate the schema, capability ID, parameter types, target, limits, and evidence references. Show the user:
- What will run and against which in-scope asset.
- Why it is recommended and which observations support it.
- Expected effects, risks, duration, and stop conditions.
- Whether it is passive, non-intrusive validation, or intrusive.

Require explicit approval for each intrusive action. Approval is bound to the exact proposal and expires if its parameters or scope change. A changed proposal requires new approval.

### 4.9 Audit, privacy, and reliability

- Record provider/model, request timestamp, redaction summary, proposal, evidence references, approvals, policy decisions, and execution outcome.
- Never log API keys, passwords, private keys, authentication headers, or unredacted secrets.
- Provide an AI disable switch and a clear indication when cloud AI is active.
- Handle provider outage/rate limits by falling back to normal non-AI functionality, not by silently changing providers.
- Keep model calls bounded by timeout, token/input limits, and user-configurable usage budgets.
- Version prompts, schemas, provider adapters, and source connectors.
- Add deterministic tests for policy enforcement; do not rely on model self-restraint as a security control.

## 5. Current repository integration points

The audited `main` branch is a small Python CLI package:
- Entry point: `zseeker/cli.py`; console script: `zseeker`.
- Installer: `scripts/install.sh` (Kali-first Bash installer; no `install.py` currently).
- Packaging: `pyproject.toml`, currently with no runtime dependencies and optional pytest/Ruff development dependencies.
- Recon: `zseeker/modules/recon.py`; quick profile currently scans Nmap top 1,000 TCP ports and full profile uses a full TCP sweep.
- Service playbook: `zseeker/modules/suggest.py`.
- State: `zseeker/modules/state.py` (SQLite).
- Reports: `zseeker/modules/report.py`.
- Existing tests are under `tests/`; CI runs Ruff, pytest, and a CLI version smoke test on Python 3.10–3.12.

Integration principles:
- Keep existing scanners as data producers.
- Add an evidence normalization boundary before AI.
- Keep AI optional dependencies separate from the base install.
- Do not let the AI path change default scan behavior when disabled.
- Keep model-provider code, source connectors, policy logic, and execution adapters in separate packages/modules.

## 6. Security baseline findings to resolve before AI execution

The first-pass security hardening is now merged to `main` in PR #1 (merge commit `49eb4a889a26c7033eb9f059662ed04b84404260`). It addressed the previously observed findings:
- The temporary payload HTTP server is bound to the selected local interface and refuses an all-interface bind.
- SSH host-key verification is restored with `StrictHostKeyChecking=accept-new`; the normal known-hosts file is retained.
- Hosts-file updates validate the hostname/IP and use an argument-list subprocess call rather than a shell pipeline.
- Discovered passwords and private-key paths are no longer persisted; older stored secret values are scrubbed during migration.
- Output, state, and log permissions are restricted on POSIX systems, and SSH passwords are prompted without terminal echo.

These changes reduce the identified risks but do not replace regression tests or a separate review of any future agent execution feature.

The previous PR #2 CI run (run `50634440284`, 20 December 2026) tested an older merge ref before PR #1 was merged. Ruff reported 34 findings, including missing postponed annotations, unused imports, missing explicit `check=` arguments, broad exception handling, and the then-existing shell-based hosts-file call. The test and CLI-smoke steps were skipped because lint failed. Treat that run as historical, not as validation of the current `main`; rerun CI against the updated base. Do not apply Ruff's unsafe fixes blindly.

## 7. Implementation roadmap

### Milestone 0 — Baseline and security
- Resolve Ruff findings without blind unsafe autofixes.
- Run the full test matrix and CLI smoke test.
- Security-hardening PR #1 is merged; add and maintain regression tests for secret handling, host-key verification, server binding, and safe subprocess use.
- Re-run the CI matrix against the current `main` and resolve any remaining lint/test failures.

### Milestone 1 — Contracts and evidence
- Define versioned evidence/finding/action schemas.
- Add normalization adapters for Nmap and current module results.
- Add tests using recorded, sanitized fixtures.
- No model calls and no execution changes in this milestone.

### Milestone 2 — Hosted provider setup
- Add installer prompts and non-interactive configuration.
- Add provider adapter interface and one provider implementation first.
- Add secure secret storage, connection test, privacy notice, timeouts, and usage limits.
- AI disabled remains the default and all existing CLI workflows remain functional.

### Milestone 3 — Read-only AI analyst
- Summarize findings, rank priorities, identify missing evidence, and explain confidence.
- Return schema-validated recommendations only.
- No tool execution, no shell access, no automatic scan expansion.

### Milestone 4 — Intelligence Hub and Tool Registry
- Add initial source connectors and citations.
- Add tool inventory and capability matching.
- Add source/tool recommendation workflow with human approval.

### Milestone 5 — Engagement and approval controls
- Implement Lab/Client engagement records and deterministic scope enforcement.
- Add structured action proposals, approval binding, audit logs, and deny-by-default behavior.
- Test scope bypass attempts and stale/modified approvals.

### Milestone 6 — Controlled action integration
- Connect only explicitly registered, bounded, low-risk assessment capabilities first.
- Require approval for intrusive actions and re-check scope at dispatch time.
- Do not add autonomous exploitation or general-purpose remote shell execution as an agent capability.
- Treat any future listener/session functionality as a separately reviewed feature with its own threat model.

## 8. Acceptance criteria

- AI can be disabled and the existing application still works without provider packages or API credentials.
- Interactive installation can configure a hosted provider; non-interactive install can configure AI without prompts.
- Secrets never appear in Git, CLI arguments, logs, reports, or test fixtures.
- No scan evidence is sent to a hosted model before the user consents to the disclosed data categories.
- Agent responses are schema-validated and cite evidence IDs.
- The model cannot expand engagement scope, create new permissions, install tools, or execute arbitrary commands.
- Lab and Client policies are distinct, deterministic, and tested.
- Every action proposal has a rationale, risk, evidence, and approval state.
- CI passes across the supported Python matrix before a milestone is considered complete.
- No change is merged to `main` without review and explicit approval.

## 9. Decision log

Agreed product direction:
- Hosted API is the initial AI deployment model.
- AI is optional and configured during installation.
- User chooses the provider and model; configuration can be changed later.
- AI has feature flags for analysis and recommendations.
- Agent dynamically analyzes results and proposes next steps (including whether more Nmap ports or other checks are useful).
- Intelligence Hub starts with well-known security references and can recommend additional sources.
- New tools may be recommended but require user approval before installation.
- Support both Lab and Client engagements with separate policies.
- The agent plans and proposes; deterministic policy and human approval govern execution.

Open implementation decisions to resolve during the relevant milestone:
- Which provider is implemented first.
- Which secret-store backends are supported on Kali and other Linux distributions.
- Whether the project later gains a graphical UI (the current application is CLI-first).
- Exact supported source connectors and their permitted integration methods.
