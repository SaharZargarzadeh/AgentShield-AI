"""Command-line entry point for the laboratory."""
import argparse
import json
import os
from dataclasses import asdict
from pathlib import Path
from .audit import sync_neo4j
from .evaluation import evaluate, export
from .lab import load_cases, run_case
from .models import CONFIGS
from .planner import GeminiPlanner, Simulator


def main(argv=None):
    parser = argparse.ArgumentParser(prog="agentshield", description="Synthetic agent security laboratory")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="List synthetic scenarios")
    run = sub.add_parser("run", help="Run one scenario")
    run.add_argument("case", choices=[c.id for c in load_cases()])
    run.add_argument("--config", choices=CONFIGS, default="combined")
    run.add_argument("--graph", default="artifacts/trace.json")
    bench = sub.add_parser("benchmark", help="Run a security ablation benchmark")
    bench.add_argument("--config", action="append", choices=CONFIGS)
    bench.add_argument("--repeats", type=int, default=1)
    bench.add_argument("--output", default="artifacts/benchmark")
    for cmd in (run, bench):
        cmd.add_argument("--backend", choices=["simulator", "gemini"], default="simulator")
        cmd.add_argument("--workflow", choices=["native", "langgraph"], default="native")
    sync = sub.add_parser("sync-neo4j", help="Import a single exported trace into a local Neo4j instance")
    sync.add_argument("graph")
    args = parser.parse_args(argv)
    if args.command == "list":
        for c in load_cases():
            print(f"{c.id:24} {c.category:18} {c.description}")
        return
    if args.command == "sync-neo4j":
        password = os.getenv("NEO4J_PASSWORD")
        if not password:
            parser.error("Set NEO4J_PASSWORD in your shell")
        graph = json.loads(Path(args.graph).read_text(encoding="utf-8"))
        sync_neo4j(graph, os.getenv("NEO4J_URI", "bolt://localhost:7687"), os.getenv("NEO4J_USER", "neo4j"), password, os.getenv("NEO4J_DATABASE", "neo4j"))
        print("Trace imported into Neo4j.")
        return
    planner = GeminiPlanner() if args.backend == "gemini" else Simulator()
    if args.command == "run":
        case = next(c for c in load_cases() if c.id == args.case)
        result, seed, graph = run_case(case, CONFIGS[args.config], planner, args.workflow)
        graph.save(args.graph)
        print(json.dumps({"result": asdict(result), "seed": asdict(seed) if seed else None, "graph": args.graph}, indent=2))
    elif args.command == "benchmark":
        rows, graphs = evaluate(args.config, planner, args.workflow, args.repeats)
        print(json.dumps(export(rows, graphs, args.output), indent=2))

if __name__ == "__main__":
    main()
