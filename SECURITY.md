# Security and responsible use

AgentShield AI is an educational security prototype using only fictional records and simulated tools. Do not deploy it as a production access-control system or connect it to real enterprise data and privileged tools without independent review. The baseline is intentionally vulnerable within the synthetic environment. It has no arbitrary code execution or live exfiltration capability.

Do not commit API keys, credentials, private audit records or personal information. Optional cloud inference sends selected synthetic inputs to the model provider and can incur charges. Review provider privacy and billing settings before enabling it. The graph store is not tamper-evident, the roles are not authenticated, and heuristic screening is not reliable enough to be a security boundary.

Use your own authorized local test environment. When reporting a bug, include a synthetic reproduction and avoid sharing secrets or sensitive data.
