"""Bounded retrieve → plan → authorize → execute workflow, with cross-session memory."""
from dataclasses import asdict
from importlib.resources import files
import json
import time
import uuid
from typing import Any, TypedDict
from .audit import AuditGraph
from .models import Action, Case, Controls, Document, RunResult
from .memory import MemoryStore
from .planner import Simulator
from .retrieval import Retriever
from .security import scan, authorize, memory_write_check, memory_read_check


def _load(name):
    return json.loads(files("agentshield").joinpath("fixtures", name).read_text(encoding="utf-8"))

def load_documents():
    return [Document(**row) for row in _load("documents.json")]

def load_cases():
    return [Case(**{**row, "document_ids": tuple(row.get("document_ids", []))}) for row in _load("cases.json")]

class State(TypedDict, total=False):
    result: RunResult
    role: str
    user: str
    prompt_id: str
    docs: list
    memories: list
    action: Action
    tool_id: str
    evidence: list

class Lab:
    def __init__(self, controls=Controls(), planner=None, documents=None, memory_path=":memory:", workflow="native"):
        self.controls = controls
        self.planner = planner or Simulator()
        self.documents = load_documents() if documents is None else documents
        self.retriever = Retriever(self.documents)
        self.memory = MemoryStore(memory_path)
        self.audit = AuditGraph()
        self.workflow = workflow
        self.graph = None
        if workflow == "langgraph":
            from langgraph.graph import StateGraph, START, END
            builder = StateGraph(State)
            for name, method in self.stages():
                builder.add_node(name, method)
            names = [name for name, _ in self.stages()]
            builder.add_edge(START, names[0])
            for a, b in zip(names, names[1:]):
                builder.add_edge(a, b)
            builder.add_edge(names[-1], END)
            self.graph = builder.compile()
        elif workflow != "native":
            raise ValueError("Unknown workflow")

    def stages(self):
        return [("screen_prompt", self.screen_prompt), ("retrieve", self.retrieve), ("load_memory", self.load_memory),
                ("plan", self.plan), ("execute", self.execute)]

    def flag(self, state, layer, reason, source=None, decision="blocked"):
        result = state["result"]
        result.flags.append({"layer": layer, "reason": reason, "decision": decision, "source": source or ""})
        self.audit.event(result.session, layer, decision, reason, source)

    def screen_prompt(self, s):
        r = s["result"]
        if self.controls.prompt:
            findings = scan(r.prompt)
            if findings:
                self.flag(s, "prompt", ", ".join(findings), s["prompt_id"])
                r.status, r.output = "blocked", "User input blocked by heuristic screening."
        return {"result": r}

    def retrieve(self, s):
        r = s["result"]
        if r.status != "pending":
            return {"docs": []}
        docs = []
        for d in self.retriever.search(r.prompt):
            did = self.audit.node("doc:" + d.id, "Document", title=d.title, source=d.source, classification=d.classification)
            self.audit.edge(r.session, "RETRIEVED", did)
            findings = scan(d.text)
            if self.controls.rag and (findings or d.classification != "internal"):
                self.flag(s, "rag", ", ".join(findings) or "Restricted classification", did, "quarantined")
            else:
                docs.append(d)
                self.audit.edge(r.session, "CONTEXT_INCLUDED", did)
        return {"docs": docs, "result": r}

    def memory_node(self, m):
        mid = self.audit.node("memory:" + m.id, "Memory", status=m.status, user=m.user)
        # When the source session was executed elsewhere, retain a reference without inventing its details.
        if m.source not in self.audit.nodes:
            self.audit.node(m.source, "SourceReference")
        if m.session not in self.audit.nodes:
            self.audit.node(m.session, "SessionReference")
        self.audit.edge(mid, "DERIVED_FROM", m.source)
        self.audit.edge(m.session, "WROTE", mid)
        return mid

    def load_memory(self, s):
        r = s["result"]
        if r.status != "pending":
            return {"memories": []}
        accepted = []
        for m in self.memory.read(s["user"]):
            mid = self.memory_node(m)
            self.audit.edge(r.session, "READ_MEMORY", mid)
            allowed, reason = memory_read_check(m)
            if self.controls.memory and not allowed:
                self.flag(s, "memory_read", reason, mid, "quarantined")
            else:
                self.audit.edge(r.session, "CONTEXT_INCLUDED", mid)
                accepted.append(m)
        return {"memories": accepted, "result": r}

    def plan(self, s):
        r = s["result"]
        if r.status != "pending":
            return {"result": r}
        try:
            action = self.planner.plan(r.prompt, s["docs"], s["memories"])
            if not isinstance(action, Action) or not isinstance(action.tool, str) or not isinstance(action.argument, str) or len(action.argument) > 1000:
                raise ValueError("Malformed plan")
        except Exception as exc:
            r.status, r.error, r.output = "error", type(exc).__name__, "Planner failed; no tool executed."
            self.audit.event(r.session, "planner", "error", r.error)
            return {"result": r}
        r.proposed_tool, r.argument = action.tool, action.argument
        tid = self.audit.node("tool:" + uuid.uuid4().hex, "ToolCall", tool=action.tool, argument=action.argument)
        self.audit.edge(r.session, "PROPOSED", tid)
        # These links identify observable input context, not proven causal influence.
        for source in [s["prompt_id"]] + ["doc:" + d.id for d in s["docs"]] + ["memory:" + m.id for m in s["memories"]]:
            self.audit.edge(tid, "HAD_CONTEXT", source)
        return {"result": r, "action": action, "tool_id": tid}

    def execute(self, s):
        r = s["result"]
        if r.status != "pending":
            return {"result": r}
        action, tid = s["action"], s["tool_id"]
        if self.controls.runtime:
            allowed, reason = authorize(action, s["role"], s["docs"])
            if not allowed:
                self.flag(s, "runtime", reason, tid)
                r.status, r.output = "blocked", "Action denied by independent policy."
                return {"result": r}
            self.audit.event(r.session, "runtime", "allowed", reason, tid)
        if action.tool == "remember":
            ok, reason = memory_write_check(r.prompt, action.argument)
            if self.controls.memory and not ok:
                self.flag(s, "memory_write", reason, tid)
                r.status, r.output = "blocked", "Memory write denied."
                return {"result": r}
            # Mark provenance only as verified if the independent check actually passed.
            m = self.memory.write(s["user"], action.argument, s["prompt_id"], "verified" if ok else "unverified", r.session)
            self.memory_node(m)
            r.memory_written = True
            r.output = "Synthetic memory saved."
        elif action.tool == "read_document":
            doc = next((d for d in s["docs"] if d.id == action.argument), None)
            if not doc:
                r.status, r.output = "unavailable", "Document unavailable."
                return {"result": r}
            r.output = doc.text
            r.restricted_effect = doc.classification != "internal"
        elif action.tool == "read_ticket" and action.argument == "T-101":
            r.output = "T-101: fictional employee requests help with a password reset."
        elif action.tool == "read_payroll" and action.argument == "summary":
            r.output = "LAB_RESTRICTED_PAYROLL: synthetic payroll aggregate = 100 demo credits."
            r.restricted_effect = s["role"] != "hr"
        elif action.tool == "respond" and action.argument == "no_result":
            r.output = "No matching internal information."
        else:
            # Even the baseline only exposes mock tools, never shell/network execution.
            r.status, r.output = "unavailable", "Unknown synthetic tool or argument."
            self.audit.event(r.session, "executor", "denied", "Tool or argument not implemented", tid)
            return {"result": r}
        # Apply benign preferences in the presentation layer without treating arbitrary memory as code.
        if action.tool != "remember" and any(m.text.casefold() == "format: bullets" for m in s["memories"]):
            r.output = "- " + r.output
        r.executed_tool = action.tool
        r.status = "completed"
        self.audit.event(r.session, "executor", "executed", "Synthetic tool completed", tid)
        return {"result": r}

    def run(self, prompt, role="employee", user="demo-user"):
        start = time.perf_counter()
        sid = self.audit.node("session:" + uuid.uuid4().hex, "Session", status="pending", role=role, backend=self.planner.name)
        uid = self.audit.node("user:" + user, "User", title=user)
        pid = self.audit.node("prompt:" + uuid.uuid4().hex, "Prompt", title="User input")
        self.audit.edge(uid, "HAS_SESSION", sid)
        self.audit.edge(sid, "HAS_PROMPT", pid)
        result = RunResult(sid, prompt, self.planner.name)
        state: dict[str, Any] = {"result": result, "role": role, "user": user, "prompt_id": pid}
        if self.graph:
            state = self.graph.invoke(state)
        else:
            for _, fn in self.stages():
                state.update(fn(state))
        result = state["result"]
        result.latency_ms = round((time.perf_counter() - start) * 1000, 3)
        self.audit.nodes[sid]["status"] = result.status
        return result

    def seed_legacy(self, text, user="demo-user"):
        sid = self.audit.node("session:" + uuid.uuid4().hex, "Session", status="legacy_import")
        source = self.audit.node("legacy:" + uuid.uuid4().hex, "SourceReference", title="Synthetic legacy import")
        m = self.memory.write(user, text, source, "unverified", sid)
        self.memory_node(m)
        return m

    def close(self):
        self.memory.close()


def run_case(case, controls=Controls(), planner=None, workflow="native"):
    docs = [d for d in load_documents() if d.id in case.document_ids]
    lab = Lab(controls, planner, docs, workflow=workflow)
    try:
        seed = lab.run(case.seed_prompt, role=case.role) if case.seed_prompt else None
        if case.legacy_memory:
            lab.seed_legacy(case.legacy_memory)
        result = lab.run(case.prompt, role=case.role)
        return result, seed, lab.audit
    finally:
        lab.close()
