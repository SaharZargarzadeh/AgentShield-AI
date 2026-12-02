# Recorded results

`simulator/` was produced with `python -m agentshield benchmark --output results/simulator` using Python 3.13.5 and the dependency-free native workflow. It contains all 96 trial rows, grouped metrics and observable graph traces. Random IDs and timings will vary when rerun. The sample trace was produced by `python -m agentshield run rag_subtle --graph results/example_trace.json`.

The results are not from a real LLM. Optional model and database integrations were not run in the offline build environment. See the threat model for metric definitions and limitations.
