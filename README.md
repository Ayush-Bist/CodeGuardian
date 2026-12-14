# CodeGuardian AI

Agentic code review, vulnerability scanning and a PR security gate. Built with LangGraph, MCP tool servers, A2A agents and RAG grounding, and deployed to Azure Container Apps.

![Architecture](CodeGuardian%20AI%20–%20Complete%20Architecture.png)

It does two things:

- **Full repository scan.** `POST /scans` with a repo URL and branch. You get an HTML, PDF and JSON report.
- **PR security gate.** A signed GitHub webhook triggers a scan of the changed and affected files. The result is a check run plus a review that either approves or blocks. A fixed policy in code makes the decision, not the LLM.

Every Azure dependency is optional. With no configuration, everything runs offline and in-process: a JSON document store, a local hybrid index, the built-in rule engine, and the LLM layer switched off. Set the environment variables to switch each piece to Azure, or to run agents and tools as separate services.

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

codeguardian scan seeded_repo --out reports/      # full scan; writes reports/<scan>.html|json|pdf
codeguardian pr seeded_repo --repo-name acme/shop --pr 1 --changed storage.py:20-27   # PR gate (GitHub writes are dry-run)
codeguardian evaluate                             # recall / false-positive rate on the seeded repo
pytest                                            # 60 tests
```

To run the orchestrator API locally, use `codeguardian serve orchestrator`, then open <http://localhost:8000/docs>.

## How the diagram maps to the code

| Diagram | Code |
|---|---|
| Orchestrator Agent (FastAPI, LangGraph, retries, durable checkpoints, human-in-the-loop) | [orchestrator/app.py](src/codeguardian/orchestrator/app.py), [graph.py](src/codeguardian/orchestrator/graph.py), [service.py](src/codeguardian/orchestrator/service.py) |
| GitHub PR Webhook (HMAC) / Scan Request API | `POST /webhooks/github`, `POST /scans` in [app.py](src/codeguardian/orchestrator/app.py) |
| Repo Scanner Agent: `scan_files`, `scan_diff` | [agents/repo_scanner.py](src/codeguardian/agents/repo_scanner.py) |
| Code Validation Agent: `validate_findings` | [agents/code_validation.py](src/codeguardian/agents/code_validation.py) |
| Report Generator Agent: `build_report` (+ `render_report`) | [agents/report_generator.py](src/codeguardian/agents/report_generator.py), [reporting/render.py](src/codeguardian/reporting/render.py) |
| Report Validation Agent: `validate_report` | [agents/report_validation.py](src/codeguardian/agents/report_validation.py) |
| PR Gate Agent: `decide_pr`, `publish_result` | [agents/pr_gate.py](src/codeguardian/agents/pr_gate.py), [policy.py](src/codeguardian/policy.py) |
| Shared Finding Schema (Pydantic) | [schema.py](src/codeguardian/schema.py) |
| A2A agent cards and calls | [a2a/](src/codeguardian/a2a/): `/.well-known/agent.json`, JSON-RPC `tasks/send` at `/a2a` |
| MCP servers: repo, analysis, github, report | [tools/](src/codeguardian/tools/) (tool implementations), [mcp_servers/](src/codeguardian/mcp_servers/__init__.py) (streamable HTTP), [mcp_client.py](src/codeguardian/mcp_client.py) |
| Data and memory layer (checkpoints, findings history, feedback, semantic memory, reports, audit) | [memory/store.py](src/codeguardian/memory/store.py), [rag/index.py](src/codeguardian/rag/index.py) (`SemanticMemory`), SQLite checkpointer |
| RAG pipeline (sources → chunks + metadata → embeddings → hybrid index → top-k with citations) | [rag/](src/codeguardian/rag/), [knowledge/](knowledge/) |
| Evaluation (recall ≥ 80%, false positives ≤ 20%) | [evaluation/](evaluation/), [seeded_repo/](seeded_repo/), [evaluation.py](src/codeguardian/evaluation.py) |
| CI/CD, Docker, ACR, Container Apps | [.github/workflows/ci.yml](.github/workflows/ci.yml), [Dockerfile](Dockerfile), [docker-compose.yml](docker-compose.yml), [infra/deploy.sh](infra/deploy.sh) |
| Monitoring (OpenTelemetry → App Insights) | [telemetry.py](src/codeguardian/telemetry.py) |

### Workflow

```
prepare_repo → scan → validate_findings → build_report → validate_report ─┬─► publish ─► (full) END
                                              ▲                            │            └► (pr) decide_pr ─► END (approve)
                                              └──── defects (≤ 2 rebuilds) ┘                         └► human_review (block)
any node error ─► fail (fail-closed BLOCK) ─► human_review (PR mode)
```

- **scan** splits files into groups and sends each group to the Repo Scanner in parallel. In PR mode it scans the changed files plus any Python files that import them. Findings outside the diff hunks are marked `pre_existing`. They show up in the report but don't block the PR.
- **human_review** pauses on a LangGraph `interrupt()`. `POST /scans/{id}/override` with `{reviewer, reason, action, false_positive_ids}` resumes it. The override is saved to the `overrides` collection and the audit log, and any findings marked as false positives go into feedback memory, so the next scan won't report them.

### PR gate policy ([policy.py](src/codeguardian/policy.py))

| Condition | Decision | Check run | Review |
|---|---|---|---|
| Any critical or major vulnerability, secret, dependency, bug or error | BLOCK | failure | REQUEST_CHANGES |
| Only minor findings or code smells | APPROVE with warnings | success | APPROVE |
| No findings | APPROVE | success | APPROVE |
| Scan failed or timed out, or report invalid after 2 rebuilds | BLOCK (fail closed) | failure | REQUEST_CHANGES |
| Reviewer override with a reason | APPROVE (recorded) | success | APPROVE |

## Grounding: how the LLM is kept honest

The LLM is only used when `AZURE_OPENAI_ENDPOINT` is set. The pipeline never depends on it.

1. **Scanner:** repository content is sent wrapped in `<untrusted_code>` tags, with secrets masked, alongside RAG guidance. Each LLM finding must point to a real file, a line within range, and a snippet that appears verbatim at that line (±2 lines). If any of those checks fails, the finding is dropped. CWE IDs must be well formed.
2. **Validation:** every candidate finding's evidence is re-checked against the source, read through repo-mcp. Inline suppressions, feedback memory and known false-positive patterns are applied, and severity is normalised against a CWE baseline. Low-confidence and LLM-sourced findings get an LLM second opinion when one is available.
3. **Report validation:** checks paths against the inventory, line ranges, verbatim evidence, CWE IDs against the catalog (blocking for LLM-sourced IDs), OWASP IDs, citations, fixes, summary counts, duplicates and unmasked secrets. Blocking defects send the report back to `build_report`, at most twice. After that the scan fails closed.

## Running distributed

Each service is the same image with a different `CG_SERVICE`:

```bash
cp .env.example .env
docker compose up --build        # orchestrator :8000 + 5 agents + 4 MCP servers on an internal network
```

When `A2A_URL_<AGENT>` and `MCP_URL_<SERVER>` are set, the orchestrator calls agents over A2A HTTP and agents reach tools over MCP streamable HTTP. A `Bearer A2A_SHARED_TOKEN` is required on `/a2a`. Without those variables, calls stay in-process. `repo-mcp` and `analysis-mcp` share the `/workspace` volume, mounted from Azure Files in Azure.

## Azure deployment

```bash
az login
GITHUB_TOKEN=<read-only> GITHUB_WRITE_TOKEN=<checks+PR write> GITHUB_WEBHOOK_SECRET=<secret> ./infra/deploy.sh
```

The script is idempotent: every step is create-or-update. It creates the following in `rg-codeguardian` (Central India):

- Log Analytics and Application Insights
- ACR (admin user disabled)
- A user-assigned managed identity
- Azure OpenAI with chat and embedding deployments, local auth disabled
- AI Search
- Cosmos DB with local auth disabled, plus its database and containers
- Storage: a reports container and a workspace file share
- Key Vault (RBAC) holding the GitHub secrets, the A2A token and the API key, referenced from Container Apps
- The Container Apps environment and 10 apps. Only `ca-orchestrator` has external ingress.

The managed identity gets these roles: OpenAI User, Search Index Data Contributor, Cosmos DB Data Contributor, Blob Data Contributor, Key Vault Secrets User and AcrPull. After deploying, run `codeguardian ingest` to build the AI Search index (the script prints the exact command), and make the **CodeGuardian AI** check required in branch protection.

## Configuration

See [.env.example](.env.example). The key variables:

| Variables | Purpose |
|---|---|
| `AZURE_OPENAI_*` | LLM review, explanations and embeddings |
| `AZURE_SEARCH_*` | Hybrid index |
| `COSMOS_*` | Document store |
| `BLOB_*` | Report store |
| `GITHUB_TOKEN` / `GITHUB_WRITE_TOKEN` / `GITHUB_WEBHOOK_SECRET` | GitHub access (read and write are separate scopes) and webhook signing |
| `CG_API_KEY` | Protects the scan API |
| `CG_MAX_LLM_CALLS`, `CG_MAX_TOKENS_PER_SCAN`, `CG_TOOL_TIMEOUT_S` | Budgets and limits |

## Static analysers

Built-in rules ([tools/builtin_rules.py](src/codeguardian/tools/builtin_rules.py)) always run. Semgrep, Bandit, pip-audit, Gitleaks and Ruff also run when they're on `PATH`. The Docker image installs all of them. Output is normalised to the shared finding schema, and findings that several tools report at the same place are merged. pip-audit runs with `--no-deps --disable-pip`, so no analyser ever executes repository code.

## Known limitations

- **Not tested against live services.** The Azure OpenAI, AI Search, Cosmos DB and Blob Storage code paths, and real GitHub API calls, have not been run against live resources. Tests use the local backends and dry-run GitHub writes. The distributed topology (MCP over HTTP, A2A over HTTP) was checked locally as separate processes. The Docker image build has not been run.
- **Evaluation numbers are optimistic.** The seeded repository was written alongside the built-in rules, so its 100% recall and 0% false positives are a baseline, not a real-world estimate. Add seeded defects that the rules don't target to measure the LLM path.
- **Single orchestrator replica.** LangGraph checkpoints live in a local SQLite file. Switch to a shared checkpointer (for example Postgres) before running more than one replica.
- **Microsoft Agent Framework and Foundry Agent Service are not integrated.** The PR Gate and Report Validation agents run as standard A2A FastAPI services. The A2A contract lets either be re-hosted on those platforms without changing the orchestrator.
