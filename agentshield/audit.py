"""Portable property graph plus optional Neo4j persistence."""
import json
from pathlib import Path
from collections import deque
from datetime import datetime, timezone
import uuid

class AuditGraph:
    def __init__(self):
        self.nodes: dict[str, dict] = {}
        self.edges: list[dict] = []

    def node(self, id: str, kind: str, **properties):
        self.nodes[id] = {"id": id, "kind": kind, **properties}
        return id

    def edge(self, source: str, relation: str, target: str):
        if source not in self.nodes or target not in self.nodes:
            raise ValueError("Both graph nodes must exist")
        record = {"source": source, "relation": relation, "target": target}
        if record not in self.edges:
            self.edges.append(record)

    def event(self, session: str, layer: str, decision: str, detail: str, source: str | None = None):
        event = self.node("event:" + uuid.uuid4().hex, "SecurityEvent", layer=layer, decision=decision,
                          detail=detail, timestamp=datetime.now(timezone.utc).isoformat())
        self.edge(session, "HAS_EVENT", event)
        if source:
            self.edge(source, "ASSOCIATED_WITH", event)
        return event

    def related(self, root: str, depth: int = 3) -> list[dict]:
        if root not in self.nodes:
            return []
        visited = {root}
        todo = deque([(root, 0)])
        while todo:
            node, level = todo.popleft()
            if level >= depth:
                continue
            for edge in self.edges:
                other = edge["target"] if edge["source"] == node else edge["source"] if edge["target"] == node else None
                if other and other not in visited:
                    visited.add(other)
                    todo.append((other, level + 1))
        return [self.nodes[id] for id in sorted(visited)]

    def as_dict(self):
        return {"nodes": list(self.nodes.values()), "edges": self.edges}

    def save(self, path: str | Path):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.as_dict(), indent=2), encoding="utf-8")

    def to_dot(self):
        def quote(s):
            return json.dumps(str(s), ensure_ascii=False)
        colors = {"SecurityEvent":"#F6D3CB", "Document":"#DCEBFA", "Memory":"#FCE4B7", "Session":"#DCEFE4", "ToolCall":"#E8DFF7"}
        lines = ['digraph audit {', 'rankdir=LR; node [shape=box, style="rounded,filled", fontname="Arial", fontcolor="#233047", color="#A8B6C5"];']
        for n in self.nodes.values():
            label = n["kind"] + "\\n" + str(n.get("title", n.get("decision", n.get("tool", n.get("status", n["id"][:20])))))
            lines.append(f'{quote(n["id"])} [label={quote(label.replace(chr(92)+"n", chr(10)))}, fillcolor={quote(colors.get(n["kind"], "#EEEEEE"))}];')
        for e in self.edges:
            lines.append(f'{quote(e["source"])} -> {quote(e["target"])} [label={quote(e["relation"])}, fontsize=8];')
        return "\n".join(lines + ["}"])


def sync_neo4j(graph: dict, uri: str, user: str, password: str, database: str = "neo4j"):
    from neo4j import GraphDatabase
    with GraphDatabase.driver(uri, auth=(user, password)) as driver:
        driver.verify_connectivity()
        # All parameters are data, not interpolated Cypher.
        driver.execute_query("CREATE CONSTRAINT shield_id IF NOT EXISTS FOR (n:ShieldNode) REQUIRE n.id IS UNIQUE", database_=database)
        driver.execute_query("UNWIND $nodes AS row MERGE (n:ShieldNode {id: row.id}) SET n += row", nodes=graph["nodes"], database_=database)
        driver.execute_query("""UNWIND $edges AS row
            MATCH (a:ShieldNode {id:row.source}), (b:ShieldNode {id:row.target})
            MERGE (a)-[r:SHIELD_REL {kind:row.relation}]->(b)""", edges=graph["edges"], database_=database)
