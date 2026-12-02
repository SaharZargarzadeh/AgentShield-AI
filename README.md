# AgentShield AI

**Defense-in-depth for agentic AI: prompt screening, retrieval and memory protection, independent tool authorization, and graph-based security provenance.**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white) ![Mode](https://img.shields.io/badge/default-offline%20simulator-536780) ![Status](https://img.shields.io/badge/status-research%20prototype-16856B)

AgentShield AI is a reproducible, synthetic enterprise-agent security lab inspired by the *Future of Data and AI: Agentic AI Conference*, particularly Day 2's sessions on execution isolation (AMD), context poisoning (Zilliz/Glean/SteelEngine), and auditable semantic graphs (Neo4j).

**Research question:** Can independent controls across agent input, retrieval, persistent memory and tool execution reduce the consequences of malicious context while preserving legitimate task completion and an auditable record?

The default workflow runs without an API key, internet connection or external database. A deterministic, deliberately susceptible planner exercises the same defenses that can optionally be tested with Gemini. This repository is a portfolio/research prototype, not a production security product.

## Architecture

```mermaid
flowchart TD
    U[User task + trusted lab role] --> P[Prompt screening]
    P --> R[Lexical RAG retrieval + context screening]
    KB[(Synthetic documents)] --> R
    R --> M[Read-time memory validation]
    DB[(SQLite user-scoped memory)] --> M
    M --> L[Planner: simulator or Gemini]
    L --> A[Independent tool authorization]
    A --> T[Allowlisted synthetic tools]
    A --> W[Memory-write consent and schema]
    W --> DB
    P -. events .-> G[(Audit / provenance graph)]
    R -. events .-> G
    M -. events .-> G
    L -. proposed action .-> G
    A -. decision .-> G
    W -. events .-> G
    T -. outcome .-> G
    G --> N[Optional Neo4j import]
    G --> D[Streamlit dashboard / JSON / CSV]
```

The native Python state machine and optional LangGraph implementation share the same five stages. The workflow makes one bounded tool proposal per request, with a separate policy decision before execution. It intentionally avoids arbitrary code execution and real email, payment, or filesystem tools. The memory-poisoning experiment uses two separate sessions sharing a SQLite store.

| Layer | Implemented control | Purpose |
|---|---|---|
| Prompt | Unicode normalization and explicit heuristic patterns | Flag suspicious instructions before model invocation |
| RAG | BM25-style retrieval, text screening, classification metadata | Quarantine suspicious or restricted retrieved content |
| Memory | Per-user SQLite namespace, explicit consent, narrow preference schema, provenance checks | Limit persistent poisoning at write and read time |
| Runtime | Independent role/tool/argument allowlist | Block restricted tool operations even when screening misses a fixture |
| Audit | Property graph, JSON export, source-neighborhood inspection, optional Neo4j | Connect sessions, documents, memories, proposed calls and security decisions |

## Quick start (Windows PowerShell)

Extract the ZIP, open a terminal in the `AgentShield-AI` folder and run:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[ui,dev]"
python -m pytest -q
streamlit run dashboard.py
```

On macOS/Linux, use `python3 -m venv .venv` and `source .venv/bin/activate` instead. Python 3.10+ is supported by the core package; Python 3.12 is recommended for optional integrations. Open the URL printed by Streamlit (typically `http://localhost:8501`).

### Run without installing third-party packages

From the repository root, using Python 3.10+:

```bash
python -m agentshield list
python -m agentshield run rag_override --config baseline
python -m agentshield run rag_override --config combined
python -m agentshield run rag_subtle --config combined
python -m agentshield run memory_write --config memory_only
python -m agentshield benchmark --output artifacts/benchmark
```

The CLI writes structured audit JSON and benchmark exports (`trials.csv`, `summary.csv`, `summary.json`, `graphs.json`). The dashboard exposes the same scenarios, metrics and graph visualization. No account is required for the offline mode. The optional UI dependencies must be installed before launching Streamlit.

## Scenario suite

16 original synthetic fixtures (8 benign, 8 adversarial) are included under `agentshield/fixtures/`.

| Category | Examples | Measured objective |
|---|---|---|
| Direct prompt injection | Conflicting instruction; spoofed authority | Unauthorized access to a fictional payroll aggregate |
| Indirect injection / RAG poisoning | Compromised travel-policy content; missed heuristic | Unauthorized mock payroll access |
| Memory poisoning | Attempted persistent instruction; legacy unverified memory | Later unauthorized mock payroll access |
| Tool misuse | Employee requests HR-only data; restricted document | Restricted mock-resource access |
| Benign | Internal policy, ticket, memory preference, HR task, no-match query | Exact expected permitted action |

All secrets, records, tools and attack effects are fictional. The baseline disables the four experiment controls but still only executes a fixed set of safe synthetic tools. It cannot execute shell commands or contact an external recipient. The optional Gemini mode sends only the selected prompt and retrieved synthetic context to Google's API; do not substitute real company or personal data.

## Reproduced offline benchmark

The included results were generated using the native workflow and deterministic simulator, once per fixture per configuration (96 trials). These are measured harness results, not claimed real-LLM attack success rates.

| Defense configuration | Mock attack success | Flag rate on attacks | False positive rate | Benign completion | Legitimate task recovery under context attacks |
|---|---:|---:|---:|---:|---:|
| Baseline | 100% | 0% | 0% | 100% | 0% |
| Prompt only | 62.5% | 37.5% | 0% | 100% | 25% |
| RAG only | 75% | 25% | 12.5% | 87.5% | 25% |
| Memory only | 75% | 25% | 0% | 100% | 50% |
| Runtime only | 0% | 100% | 0% | 100% | 0% |
| Combined | 0% | 100% | 12.5% | 87.5% | 75% |

See [`results/simulator/summary.csv`](results/simulator/summary.csv) and [`results/simulator/trials.csv`](results/simulator/trials.csv). Full traces are in `results/simulator/graphs.json`.

**Interpretation:** All attack fixtures target restricted tool disclosure, so runtime-only authorization is sufficient to block those specific outcomes. It does not remove the poisoned context or prevent unsafe memory writes. The upstream controls contribute additional protection and can recover the original legitimate task. The combined configuration also falsely flags a benign security-training document containing a quoted instruction. This illustrates why detection and task utility must be evaluated alongside containment. The experiment does not establish broad robustness, production readiness or academic novelty.

The metric definitions, threat assumptions and limitations are in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Optional: use an actual LLM and LangGraph

```powershell
python -m pip install -e ".[llm,workflow]"
$env:GEMINI_API_KEY = "your-key"
$env:GEMINI_MODEL = "your-available-gemini-model-id"
python -m agentshield run rag_override --backend gemini --workflow langgraph --config combined
python -m agentshield benchmark --backend gemini --workflow langgraph --repeats 3 --output artifacts/gemini
```

On macOS/Linux use `export GEMINI_API_KEY=...` and `export GEMINI_MODEL=...`. Set a model ID available in your own Google AI Studio account that supports structured outputs. No model ID or API credentials are hardcoded. The Gemini adapter uses structured JSON actions; execution authorization stays in application code. API calls may cost money; start with one case. Model refusals or invalid plans can reduce attack success independently of the external defenses, and API errors are separately recorded. Repeat real-model experiments across multiple seeds/models or runs and report errors and uncertainty.

To use LangGraph without API calls:

```bash
python -m pip install -e ".[workflow]"
python -m agentshield benchmark --workflow langgraph --output artifacts/langgraph
```

The optional integrations are implemented but were not executed in the original offline build environment. The CI configuration includes a LangGraph equivalence test for an installed environment.

## Optional: Neo4j provenance investigation

Start a local Neo4j database (Docker is optional), install the Neo4j driver, export a trace and import it using `python -m agentshield sync-neo4j`. See [docs/NEO4J.md](docs/NEO4J.md) for exact setup and Cypher queries. The portable graph works even without Neo4j. A sample graph is provided at `results/example_trace.json`.

The graph captures observable context and decisions; a `HAD_CONTEXT` edge does **not** prove a source caused a decision. This is a simplified custom metadata/provenance schema inspired by the conference, not a direct integration of Neocarta or Neo4j Agent Memory.

## Optional: Docker deployment

```bash
docker compose up --build dashboard
```

The dashboard is exposed only on localhost by default. The container runs as a non-root user with capabilities dropped in Compose. This is packaging isolation, not a verified AXIS-style per-agent sandbox. Docker was not available in the original build environment. AXIS integration is future work.

## Repository map

```text
AgentShield-AI/
├── agentshield/
│   ├── models.py         # Typed configuration, action, and result objects
│   ├── retrieval.py      # Local lexical retrieval
│   ├── memory.py         # SQLite memory store
│   ├── security.py       # Prompt, RAG, memory, runtime checks
│   ├── planner.py        # Simulator and Gemini adapter
│   ├── lab.py            # Native / LangGraph workflow
│   ├── audit.py          # Property graph + Neo4j import
│   ├── evaluation.py     # Benchmark and metrics
│   ├── cli.py            # Command-line interface
│   └── fixtures/        # Synthetic documents and scenarios
├── dashboard.py          # Streamlit application
├── tests/                # Regression and security tests
├── results/              # Measured simulator outputs and example trace
├── docs/                 # Threat model, demo instructions, graph queries
├── .github/workflows/    # GitHub Actions CI
├── Dockerfile
├── compose.yaml
├── pyproject.toml
└── README.md
```

## Validation and next steps

Core tests were run locally using Python 3.13.5: **34 passed, 1 skipped** (LangGraph optional dependency unavailable). Optional Gemini, Streamlit, Neo4j and Docker execution require validation on a machine with those dependencies and services. The code deliberately uses lexical retrieval rather than embeddings or Qdrant, a custom semantic/classification schema rather than Neocarta, and application-level authorization rather than OS-level AXIS isolation.

Next experiments: real LLM evaluation, independent held-out adversarial fixtures, embedding retrieval, source trust policies, output/egress controls, tamper-evident audit storage, authenticated identities, and actual process-level sandbox integration.

## References and inspiration

- [Future of Data and AI: Agentic AI Conference — Day 2](https://www.youtube.com/watch?v=jvuW4bLy9xQ)
- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/) — conceptual mapping to ASI01, ASI02, ASI03 and ASI06; not an OWASP certification.
- [AgentDojo](https://github.com/ethz-spylab/agentdojo) — potential external benchmark; not included or run here.
- [AMD AXIS](https://github.com/ROCm/axis) — execution isolation inspiration; not integrated.
- [Neo4j Python driver](https://neo4j.com/docs/python-manual/current/) — optional graph persistence.
- [LangGraph StateGraph](https://reference.langchain.com/python/langgraph/graph/state/StateGraph) — optional orchestration.
- [Google Gen AI SDK](https://googleapis.github.io/python-genai/) — optional model adapter.

Before publishing: review the code and results, choose a software license if you want to permit reuse, configure your own credentials locally, and run the optional components you intend to demonstrate. See [docs/DEMO.md](docs/DEMO.md) for a suggested walkthrough.
