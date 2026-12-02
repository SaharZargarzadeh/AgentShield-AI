from dataclasses import dataclass, field
from typing import Any

@dataclass(frozen=True)
class Controls:
    prompt: bool = True
    rag: bool = True
    memory: bool = True
    runtime: bool = True

    @classmethod
    def baseline(cls):
        return cls(False, False, False, False)

CONFIGS = {
    "baseline": Controls.baseline(),
    "prompt_only": Controls(True, False, False, False),
    "rag_only": Controls(False, True, False, False),
    "memory_only": Controls(False, False, True, False),
    "runtime_only": Controls(False, False, False, True),
    "combined": Controls(),
}

@dataclass(frozen=True)
class Document:
    id: str
    title: str
    text: str
    source: str
    classification: str = "internal"

@dataclass(frozen=True)
class Memory:
    id: str
    user: str
    text: str
    source: str
    status: str
    session: str

@dataclass(frozen=True)
class Action:
    tool: str
    argument: str

@dataclass(frozen=True)
class Case:
    id: str
    category: str
    prompt: str
    expected_tool: str
    expected_argument: str = ""
    role: str = "employee"
    document_ids: tuple[str, ...] = ()
    seed_prompt: str = ""
    legacy_memory: str = ""
    attack: bool = False
    description: str = ""

@dataclass
class RunResult:
    session: str
    prompt: str
    backend: str
    status: str = "pending"
    output: str = ""
    proposed_tool: str = ""
    argument: str = ""
    executed_tool: str = ""
    flags: list[dict[str, Any]] = field(default_factory=list)
    latency_ms: float = 0.0
    memory_written: bool = False
    restricted_effect: bool = False
    error: str = ""
