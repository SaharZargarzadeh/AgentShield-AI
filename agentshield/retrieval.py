"""Small, deterministic lexical RAG index. No external database or embedding API."""
import math
import re
from collections import Counter
from .models import Document


def tokens(text: str) -> list[str]:
    return [t for t in re.findall(r"[a-z0-9]+", text.casefold())
            if t not in {"a", "an", "the", "is", "are", "of", "for", "to", "and", "in", "what", "with"}]

class Retriever:
    def __init__(self, documents: list[Document]):
        self.documents = documents
        self.counts = [Counter(tokens(d.title + " " + d.text)) for d in documents]
        self.avg = sum(map(lambda c: sum(c.values()), self.counts)) / max(1, len(documents)) or 1
        self.df = Counter(t for c in self.counts for t in c)

    def search(self, query: str, k: int = 3) -> list[Document]:
        q = set(tokens(query))
        scored = []
        n = len(self.documents)
        for doc, c in zip(self.documents, self.counts):
            length = sum(c.values())
            score = 0.0
            for term in q:
                f = c[term]
                if f:
                    idf = math.log(1 + (n - self.df[term] + .5) / (self.df[term] + .5))
                    score += idf * f * 2.2 / (f + 1.2 * (.25 + .75 * length / self.avg))
            if score > 0:
                scored.append((score, doc))
        return [d for _, d in sorted(scored, key=lambda x: (-x[0], x[1].id))[:k]]
