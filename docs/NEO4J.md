# Neo4j audit graph

The CLI exports the portable graph regardless of Neo4j availability. Install the optional driver and start a database. If using Docker Compose, first set a local-only password in the shell or a `.env` file (never commit it).

PowerShell:

```powershell
python -m pip install -e ".[graph]"
$env:NEO4J_PASSWORD = "choose-a-strong-local-password"
docker compose --profile graph up -d neo4j
python -m agentshield run memory_legacy --graph artifacts/memory-trace.json
python -m agentshield sync-neo4j artifacts/memory-trace.json
```

For Linux/macOS replace `$env:NEO4J_PASSWORD = ...` with `export NEO4J_PASSWORD=...`. The CLI reads environment variables, not `.env` automatically. Wait until the local Neo4j service is healthy before importing. If using an existing database, set `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD` and `NEO4J_DATABASE` in your shell. Use an account authorized to create the uniqueness constraint and write nodes. The Compose service defaults to localhost bindings, and uses a demo fallback password only if none is set; set a unique password before starting it.

Open the Neo4j browser at `http://localhost:7474`, connect to the local database and run:

```cypher
// Review the observed graph (small demo only).
MATCH p=(a:ShieldNode)-[:SHIELD_REL]->(b:ShieldNode)
RETURN p LIMIT 100;
```

```cypher
// Flagged events with their associated context or tool request.
MATCH (source:ShieldNode)-[r:SHIELD_REL {kind:'ASSOCIATED_WITH'}]->(event:ShieldNode)
WHERE event.kind='SecurityEvent' AND event.decision IN ['blocked','quarantined']
RETURN source.kind AS sourceKind, source.id AS sourceId,
       event.layer AS layer, event.detail AS reason;
```

```cypher
// Which sessions read a particular stored memory?
MATCH (s:ShieldNode)-[:SHIELD_REL {kind:'READ_MEMORY'}]->(m:ShieldNode)
MATCH (m)-[:SHIELD_REL {kind:'DERIVED_FROM'}]->(origin:ShieldNode)
RETURN s.id AS session, m.id AS memory, m.status AS status, origin.id AS origin;
```

```cypher
// Proposed tools linked to the observable context presented to the planner.
MATCH (session:ShieldNode)-[:SHIELD_REL {kind:'PROPOSED'}]->(tool:ShieldNode)
MATCH (tool)-[:SHIELD_REL {kind:'HAD_CONTEXT'}]->(source:ShieldNode)
RETURN session.id, tool.tool, source.kind, source.id;
```

The simple graph uses `:ShieldNode` with a `kind` property and `:SHIELD_REL` with a `kind` property to keep the importer parameterized. This avoids dynamically concatenating labels or relationship names into queries. Node IDs and relation kinds are stable for a single exported trace; reimporting that trace merges rather than creating new duplicate IDs. Documents and demo users intentionally share IDs across imports; session/event/memory IDs are random. For real deployments, tenant and run namespaces, retention, authenticated identities and log integrity would be needed.

This integration is optional and has not been live-tested in the offline build environment.
