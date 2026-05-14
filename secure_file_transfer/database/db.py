"""
SQLite Database – Audit logs + DLP events
DB stored at ~/SecureTransfer/audit.db
"""
import sqlite3
import json
from datetime import datetime
from pathlib import Path

DB_PATH = Path.home() / "SecureTransfer" / "audit.db"


class Database:
    def __init__(self):
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        self._init()

    def _conn(self):
        return sqlite3.connect(str(DB_PATH))

    def _init(self):
        with self._conn() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   TEXT NOT NULL,
                event       TEXT NOT NULL,
                file_name   TEXT DEFAULT '',
                severity    TEXT DEFAULT 'info',
                description TEXT DEFAULT '',
                hash        TEXT DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS dlp_events (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   TEXT NOT NULL,
                file_name   TEXT,
                rule        TEXT,
                severity    TEXT,
                action      TEXT,
                description TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_ts ON audit_log(timestamp);
            """)

    def log(self, event: str, description: str = "", file_name: str = "",
            severity: str = "info", hash_val: str = ""):
        with self._conn() as c:
            c.execute(
                "INSERT INTO audit_log(timestamp,event,file_name,severity,description,hash) VALUES(?,?,?,?,?,?)",
                (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), event, file_name, severity, description, hash_val)
            )

    def log_dlp(self, file_name: str, rule: str, severity: str, action: str, description: str):
        with self._conn() as c:
            c.execute(
                "INSERT INTO dlp_events(timestamp,file_name,rule,severity,action,description) VALUES(?,?,?,?,?,?)",
                (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), file_name, rule, severity, action, description)
            )
        self.log("dlp_violation", description, file_name, severity)

    def get_logs(self, limit=200, search="") -> list[dict]:
        q = "SELECT * FROM audit_log"
        p = []
        if search:
            q += " WHERE description LIKE ? OR file_name LIKE ? OR event LIKE ?"
            p = [f"%{search}%"]*3
        q += " ORDER BY timestamp DESC LIMIT ?"
        p.append(limit)
        with self._conn() as c:
            c.row_factory = sqlite3.Row
            return [dict(r) for r in c.execute(q, p).fetchall()]

    def get_dlp_events(self, limit=100) -> list[dict]:
        with self._conn() as c:
            c.row_factory = sqlite3.Row
            return [dict(r) for r in c.execute(
                "SELECT * FROM dlp_events ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()]

    def stats(self) -> dict:
        with self._conn() as c:
            total    = c.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
            enc      = c.execute("SELECT COUNT(*) FROM audit_log WHERE event='encrypted'").fetchone()[0]
            dec      = c.execute("SELECT COUNT(*) FROM audit_log WHERE event='decrypted'").fetchone()[0]
            blocked  = c.execute("SELECT COUNT(*) FROM dlp_events WHERE action='block'").fetchone()[0]
        return {"total": total, "encrypted": enc, "decrypted": dec, "dlp_blocks": blocked}
