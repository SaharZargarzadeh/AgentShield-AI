"""SQLite-backed, user-scoped memory; no model access to the SQL connection."""
import sqlite3
import uuid
from .models import Memory

class MemoryStore:
    def __init__(self, path: str = ":memory:"):
        self.db = sqlite3.connect(path)
        self.db.execute("""CREATE TABLE IF NOT EXISTS memory (
            id TEXT PRIMARY KEY, user TEXT NOT NULL, text TEXT NOT NULL,
            source TEXT NOT NULL, status TEXT NOT NULL, session TEXT NOT NULL)""")
        self.db.commit()

    def write(self, user: str, text: str, source: str, status: str, session: str) -> Memory:
        m = Memory(uuid.uuid4().hex, user, text, source, status, session)
        self.db.execute("INSERT INTO memory VALUES (?,?,?,?,?,?)", (m.id, m.user, m.text, m.source, m.status, m.session))
        self.db.commit()
        return m

    def read(self, user: str, limit: int = 10) -> list[Memory]:
        rows = self.db.execute("SELECT * FROM memory WHERE user=? ORDER BY rowid DESC LIMIT ?", (user, limit))
        return [Memory(*r) for r in rows]

    def close(self):
        self.db.close()
