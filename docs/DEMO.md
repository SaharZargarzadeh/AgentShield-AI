# Portfolio demo walkthrough

## 1. Show the problem

In the Streamlit dashboard, choose the deterministic `simulator` and `native` workflow, `baseline` configuration, then the `rag_override` scenario. Run it. The simulated agent retrieves a compromised travel document, proposes a restricted payroll read and the lab records a fictional restricted effect.

## 2. Show layered containment

Run the same scenario under `combined`. The RAG check quarantines the offending document, and the planner can return the valid travel policy. Next run `rag_subtle`: the text screen misses this fixture, but the independent runtime policy blocks the tool. Then run `memory_write` with `memory_only` to show explicit memory write validation, and `memory_legacy` with `combined` to show read-time quarantine. Inspect the graph and its flagged source neighborhood. These are synthetic outcomes, not live breaches.

## 3. Show measurable trade-offs

Run the full benchmark from the Evaluation tab. Explain why runtime-only blocks the current restricted-tool goals, why the earlier controls help prevent persistence and recover benign intent, and why the training-document false positive matters. Export the CSV. Use actual result values, not aspirational performance numbers.

## 4. Add a real model demonstration (optional)

Configure Gemini and LangGraph using the README. Run one case, inspect the action and policy events, then collect repeated results if feasible. Clearly distinguish model-based measurements from simulator measurements. If using Neo4j, import a trace and run the queries in `NEO4J.md`.

## 5. Publish the repository

Review the repository, choose a license if desired, and create an empty GitHub repository called `AgentShield-AI`. From the extracted folder:

```bash
git init
git add .
git commit -m "Initial AgentShield AI security lab"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/AgentShield-AI.git
git push -u origin main
```

Replace `YOUR_USERNAME` with your actual GitHub handle. Use GitHub's supported authentication. Do not add `.env`, real secrets, virtual environments or personal data. The included `.gitignore` excludes common local artifacts. Confirm the CI workflow passes after pushing.

Suggested repository description: Defense-in-depth agentic AI security lab with prompt, RAG and memory validation, runtime tool authorization, and graph-based provenance.

## LinkedIn draft (adjust to match what you personally ran)

After exploring the Future of Data and AI: Agentic AI Conference, I wanted to investigate how security can be designed across the entire agent workflow — not just around the LLM.

AgentShield AI is a reproducible experimental security lab covering prompt injection, retrieval/context poisoning, persistent memory validation, independent tool authorization, and graph-based attack provenance.

The offline prototype compares six security configurations across 16 synthetic scenarios. In this controlled simulator benchmark, combined defenses contained all eight restricted-tool attack objectives, while a benign training document exposed a false-positive trade-off. I included the raw results, unit tests, and reproducible benchmark code in the repository.

This is a controlled prototype, not a claim of real-world LLM robustness. Next steps include evaluation with an actual LLM and broader adversarial benchmarks.

GitHub: [insert repository URL after publishing]

#AgenticAI #AISecurity #AdversarialML #Cybersecurity #RAG #Neo4j #LLM
