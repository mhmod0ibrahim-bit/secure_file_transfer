"""Audit Log Tab"""
from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QLineEdit, QTableWidget,
    QTableWidgetItem, QHeaderView, QFrame,
)
from PyQt5.QtCore import Qt
from PyQt5.QtGui import QColor, QFont

SEV = {"info":"#94a3b8","low":"#60a5fa","medium":"#fbbf24","high":"#fb923c","critical":"#f87171"}


class AuditTab(QWidget):
    def __init__(self, db):
        super().__init__(); self.db = db; self._build()

    def _build(self):
        v = QVBoxLayout(self); v.setContentsMargins(28, 24, 28, 24); v.setSpacing(12)

        t = QLabel("Audit Log"); t.setObjectName("SectionTitle")
        v.addWidget(t)
        s = QLabel("All encryption, decryption, and DLP events are logged here with timestamps.")
        s.setObjectName("SectionSub"); v.addWidget(s)
        v.addWidget(self._sep())

        # Toolbar
        bar = QHBoxLayout(); bar.setSpacing(10)
        bar.addWidget(self._lbl("Search:"))
        self.search = QLineEdit(); self.search.setPlaceholderText("Search events…")
        self.search.returnPressed.connect(self._refresh)
        bar.addWidget(self.search)
        ref = QPushButton("🔄 Refresh"); ref.setObjectName("OutlineBtn"); ref.clicked.connect(self._refresh)
        clr = QPushButton("🗑 Clear Log"); clr.setObjectName("DangerBtn"); clr.clicked.connect(self._clear)
        bar.addWidget(ref); bar.addWidget(clr)
        v.addLayout(bar)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Timestamp", "Event", "File", "Severity", "Description"])
        h = self.table.horizontalHeader()
        h.setSectionResizeMode(4, QHeaderView.Stretch)
        h.setDefaultSectionSize(130)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setObjectName("AuditTable")
        self.table.setFont(QFont("JetBrains Mono", 9))
        v.addWidget(self.table)

        self._refresh()

    def _lbl(self, t): l = QLabel(t); l.setObjectName("FieldLabel"); return l
    def _sep(self):    s = QFrame(); s.setFrameShape(QFrame.HLine); s.setObjectName("Separator"); return s

    def _refresh(self):
        rows = self.db.get_logs(search=self.search.text().strip())
        self.table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for c, key in enumerate(["timestamp","event","file_name","severity","description"]):
                txt  = str(row.get(key, ""))
                item = QTableWidgetItem(txt)
                if key == "severity":
                    item.setForeground(QColor(SEV.get(txt, "#94a3b8")))
                self.table.setItem(r, c, item)

    def _clear(self):
        import sqlite3
        from pathlib import Path
        db_path = Path.home() / "SecureTransfer" / "audit.db"
        conn = sqlite3.connect(str(db_path))
        conn.execute("DELETE FROM audit_log"); conn.execute("DELETE FROM dlp_events")
        conn.commit(); conn.close()
        self._refresh()
