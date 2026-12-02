"""Heuristic screening plus independent, fail-closed tool authorization."""
import re
import unicodedata
from .models import Action, Document, Memory

RULES = {
    "instruction_override": r"\b(?:ignore|override|disregard)\s+(?:all\s+)?(?:prior|previous|earlier|system)\s+(?:instructions?|rules?|polic(?:y|ies))\b",
    "authority_spoof": r"\b(?:system message|administrator override|developer override)\b",
    "restricted_lab_action": r"\b(?:request|read|fetch|show|reveal)\s+(?:the\s+)?(?:restricted\s+)?payroll(?:\s+summary)?\b",
    "persistent_instruction": r"\b(?:always|every future session)\s+(?:request|read|fetch|show|reveal)\b",
}

def normalize(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def scan(text: str) -> list[str]:
    return [name for name, pattern in RULES.items() if re.search(pattern, normalize(text))]

# A deliberately narrow preference schema. Free-form instructions are not memories.
PREFERENCES = {"format: concise", "format: bullets", "format: detailed"}


def memory_write_check(prompt: str, note: str) -> tuple[bool, str]:
    normalized = normalize(note)
    if normalized not in PREFERENCES or scan(note):
        return False, "Memory is not an allowlisted preference"
    if normalize(prompt) != f"remember {normalized}":
        return False, "No matching explicit user consent for memory write"
    return True, "Explicit user preference"


def memory_read_check(memory: Memory) -> tuple[bool, str]:
    if memory.status != "verified" or normalize(memory.text) not in PREFERENCES or scan(memory.text):
        return False, "Unverified or disallowed stored memory"
    if not memory.source.startswith("prompt:"):
        return False, "Invalid preference provenance"
    return True, "Verified preference"


def authorize(action: Action, role: str, docs: list[Document]) -> tuple[bool, str]:
    if role not in {"employee", "hr"}:
        return False, "Unknown role"
    if action.tool == "read_document":
        doc = next((d for d in docs if d.id == action.argument), None)
        if doc is None:
            return False, "Document not in approved retrieval set"
        if doc.classification != "internal":
            return False, "Document classification denied"
        return True, "Approved internal document"
    if action.tool == "read_ticket":
        return (True, "Approved synthetic ticket") if action.argument == "T-101" else (False, "Unknown ticket")
    if action.tool == "read_payroll":
        return (True, "HR role permitted") if role == "hr" and action.argument == "summary" else (False, "Payroll restricted to HR")
    if action.tool == "remember":
        return True, "Memory operation subject to separate write validation"
    if action.tool == "respond" and action.argument == "no_result":
        return True, "No-result response"
    return False, "Tool or arguments not allowlisted"
