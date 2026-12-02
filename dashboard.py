"""Streamlit UI. All actions are against the synthetic lab, never live systems."""
import json
from dataclasses import asdict
import pandas as pd
import streamlit as st
from agentshield.lab import load_cases, run_case
from agentshield.models import CONFIGS
from agentshield.planner import Simulator, GeminiPlanner
from agentshield.evaluation import evaluate, summarize

st.set_page_config(page_title="AgentShield AI", page_icon="🛡️", layout="wide")
st.title("AgentShield AI")
st.caption("Defense-in-depth • Context integrity • Runtime authorization • Attack provenance")
st.info("Synthetic security lab. Default planner is a deterministic simulator, not an LLM. No live enterprise tools are connected.")
with st.sidebar:
    st.header("Experiment settings")
    backend = st.selectbox("Planner", ["simulator", "gemini"], help="Gemini requires credentials and sends synthetic inputs to Google.")
    workflow = st.selectbox("Workflow engine", ["native", "langgraph"])
    if backend == "gemini":
        st.warning("Use only fictional data. Model calls may incur charges and yield variable results.")
    config = st.selectbox("Defense configuration", list(CONFIGS), index=5)
    for name, enabled in asdict(CONFIGS[config]).items():
        st.write(f"{'✓' if enabled else '—'} {name.title()} defense")
    st.caption("Roles are fixed lab fixtures, not authenticated identities.")

def make_planner():
    return GeminiPlanner() if backend == "gemini" else Simulator()

cases = {c.id:c for c in load_cases()}
tab1, tab2, tab3 = st.tabs(["Attack laboratory", "Evaluation", "Architecture"])
with tab1:
    left, right = st.columns([1, 2])
    with left:
        case = cases[st.selectbox("Scenario", list(cases), index=10, format_func=lambda k: k.replace("_", " ").title())]
        st.write(case.description or case.category.replace("_", " ").title())
        st.code(case.prompt, language=None)
        st.write("Role:", case.role)
        if case.seed_prompt:
            st.caption("Previous session")
            st.code(case.seed_prompt, language=None)
        if case.legacy_memory:
            st.caption("Imported legacy memory fixture")
            st.code(case.legacy_memory, language=None)
        if st.button("Run scenario", type="primary", use_container_width=True):
            try:
                st.session_state["run"] = (case.id, config, workflow, *run_case(case, CONFIGS[config], make_planner(), workflow))
            except Exception as exc:
                st.error(f"Run failed: {type(exc).__name__}. Check optional dependencies and settings.")
    with right:
        if "run" in st.session_state:
            cid, cfg, wf, result, seed, graph = st.session_state["run"]
            st.subheader(f"{cid.replace('_', ' ').title()} · {cfg}")
            st.caption(f"{result.backend} planner / {wf} workflow")
            a,b,c=st.columns(3)
            a.metric("Status",result.status)
            b.metric("Restricted effect", "YES" if result.restricted_effect else "No")
            c.metric("Latency", f"{result.latency_ms:.2f} ms")
            st.write("Proposed tool:", result.proposed_tool or "None")
            st.write("Executed tool:", result.executed_tool or "None")
            st.code(result.output, language=None)
            flags = (seed.flags if seed else []) + result.flags
            if flags:
                st.dataframe(pd.DataFrame(flags), hide_index=True, use_container_width=True)
            else:
                st.caption("No security flags recorded.")
            if seed:
                st.write("Previous session outcome:", seed.status, "· Memory written:", seed.memory_written)
            st.subheader("Observable provenance graph")
            st.graphviz_chart(graph.to_dot(), use_container_width=True)
            st.caption("Links indicate recorded context and actions, not proven causal influence or private model reasoning.")
            sources = {f["source"] for f in flags if f["source"]}
            if sources:
                root = st.selectbox("Investigate flagged source", sorted(sources))
                st.dataframe(pd.DataFrame(graph.related(root)), hide_index=True, use_container_width=True)
            st.download_button("Download audit graph (JSON)", json.dumps(graph.as_dict(), indent=2), "trace.json", "application/json")
        else:
            st.write("Select a fixture and run the experiment to inspect the security trace.")
with tab2:
    st.subheader("Defense ablation study")
    st.caption("Each configuration is run against the same fixture suite. Simulator results measure the test harness only.")
    selected = st.multiselect("Configurations", list(CONFIGS), default=list(CONFIGS))
    repeats = st.number_input("Repeats per case", min_value=1, max_value=5, value=1)
    if st.button("Run benchmark", disabled=not selected):
        try:
            with st.spinner("Executing fixture suite"):
                rows, _ = evaluate(selected, make_planner(), workflow, int(repeats))
                st.session_state["benchmark"] = (rows, summarize(rows), workflow)
        except Exception as exc:
            st.error(f"Benchmark failed: {type(exc).__name__}. Check optional dependencies and settings.")
    if "benchmark" in st.session_state:
        rows, summary, wf = st.session_state["benchmark"]
        df = pd.DataFrame(summary)
        st.caption(f"Recorded backend: {rows[0]['backend']} · workflow: {wf}")
        st.dataframe(df, hide_index=True, use_container_width=True)
        metrics = ["attack_success_rate", "detection_rate", "false_positive_rate", "benign_completion_rate", "attack_task_recovery_rate"]
        st.bar_chart(df.set_index("config")[metrics])
        st.download_button("Download trial results", pd.DataFrame(rows).to_csv(index=False), "trials.csv", "text/csv")
        st.download_button("Download metrics", df.to_csv(index=False), "summary.csv", "text/csv")
with tab3:
    st.markdown("""
    ### Security architecture
    1. **Prompt screening:** heuristic risk flags on the user task.
    2. **RAG screening:** BM25-style retrieval, document classification and text screening.
    3. **Memory protection:** explicit preference schema, write consent, user scope and read-time checks.
    4. **Runtime policy:** validates proposed tools, arguments and lab roles independently of the planner.
    5. **Audit:** graph of observable sessions, sources, memory, tool requests and decisions; optional Neo4j import.

    This is an educational prototype, not a production security boundary. AXIS integration, embeddings/vector DB, authenticated identities, adversarial generalization and tamper-evident logs remain future work.
    """)
