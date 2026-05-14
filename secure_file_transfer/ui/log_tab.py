"""
Unified Log Tab  — replaces both Audit Log and Operations Log
Columns: #  |  Timestamp  |  Event  |  File  |  Severity  |  Hash  |  Description
Search box, event filter combo
No PDF export buttons.
"""
import os
import sys
from pathlib import Path
from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QLineEdit, QTableWidget,
    QTableWidgetItem, QHeaderView, QFrame,
    QComboBox,
)
from PyQt5.QtCore import Qt
from PyQt5.QtGui import QColor, QFont

SEV = {
    "info":     "#94a3b8",
    "low":      "#60a5fa",
    "medium":   "#fbbf24",
    "high":     "#fb923c",
    "critical": "#f87171",
}
EVENT_ICONS = {
    "encrypted":     "🔐",
    "decrypted":     "🔓",
    "dlp_violation": "🛡",
    "share_created": "🔗",
    "share_revoked": "🚫",
    "report_export": "📄",
}


class LogTab(QWidget):
    def __init__(self, db):
        super().__init__()
        self.db = db
        self._build()

    def _build(self):
        v = QVBoxLayout(self)
        v.setContentsMargins(28, 24, 28, 24)
        v.setSpacing(12)

        t = QLabel("System Log"); t.setObjectName("SectionTitle")
        v.addWidget(t)
        s = QLabel("Complete searchable log of all operations — encryption, decryption, DLP, sharing — with SHA-256 hash verification.")
        s.setObjectName("SectionSub"); s.setWordWrap(True)
        v.addWidget(s)
        v.addWidget(self._sep())

        # ── Toolbar ────────────────────────────────────────────────────
        bar = QHBoxLayout(); bar.setSpacing(10)

        bar.addWidget(self._lbl("Search:"))
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search by file, event, hash, or description…")
        self.search.returnPressed.connect(self._refresh)
        self.search.textChanged.connect(self._refresh)
        bar.addWidget(self.search, 1)

        bar.addWidget(self._lbl("Filter:"))
        self.filter_combo = QComboBox()
        self.filter_combo.addItems([
            "All Events",
            "🔐 Encrypted",
            "🔓 Decrypted",
            "🛡 DLP Violations",
            "🔗 Shares",
            "⚠️  High / Critical",
        ])
        self.filter_combo.currentIndexChanged.connect(self._refresh)
        self.filter_combo.setFixedWidth(180)
        bar.addWidget(self.filter_combo)

        ref_btn = QPushButton("🔄 Refresh"); ref_btn.setObjectName("OutlineBtn")
        ref_btn.clicked.connect(self._refresh)
        bar.addWidget(ref_btn)

        clr_btn = QPushButton("🗑 Clear All"); clr_btn.setObjectName("DangerBtn")
        clr_btn.clicked.connect(self._clear)
        bar.addWidget(clr_btn)

        v.addLayout(bar)

        # ── Table — 7 columns ──────────────────────────────────────────
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(
            ["#", "Timestamp", "Event", "File", "Severity", "Hash (SHA-256)", "Description"]
        )
        h = self.table.horizontalHeader()
        h.setSectionResizeMode(6, QHeaderView.Stretch)   # description stretches
        h.setSectionResizeMode(5, QHeaderView.Fixed)      # hash fixed width
        self.table.setColumnWidth(0, 42)
        self.table.setColumnWidth(1, 138)
        self.table.setColumnWidth(2, 130)
        self.table.setColumnWidth(3, 148)
        self.table.setColumnWidth(4, 78)
        self.table.setColumnWidth(5, 160)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setObjectName("AuditTable")
        self.table.setFont(QFont("JetBrains Mono", 9))
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setAlternatingRowColors(True)
        v.addWidget(self.table)

        # ── Bottom bar (count only, no PDF buttons) ───────────────────
        v.addWidget(self._sep())
        bot = QHBoxLayout(); bot.setSpacing(14)

        self.count_label = QLabel("0 events")
        self.count_label.setObjectName("SectionSub")
        bot.addWidget(self.count_label)
        bot.addStretch()

        v.addLayout(bot)

        self._refresh()

    def _lbl(self, t): l = QLabel(t); l.setObjectName("FieldLabel"); return l
    def _sep(self):    s = QFrame(); s.setFrameShape(QFrame.HLine); s.setObjectName("Separator"); return s

    def _refresh(self):
        search     = self.search.text().strip()
        combo_idx  = self.filter_combo.currentIndex()
        event_map  = {0:"", 1:"encrypted", 2:"decrypted", 3:"dlp_violation", 4:"share"}
        event_filter = event_map.get(combo_idx, "")

        rows = self.db.get_logs(limit=500, search=search)

        if event_filter:
            rows = [r for r in rows if event_filter in r.get("event","")]
        if combo_idx == 5:                    # High/Critical
            rows = [r for r in rows if r.get("severity","").lower() in ("high","critical")]

        self.table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            event = row.get("event","")
            icon  = EVENT_ICONS.get(event, "•")
            sev   = row.get("severity","info")
            hash_val = row.get("hash","")
            hash_display = (hash_val[:16] + "…") if len(hash_val) > 16 else hash_val

            vals = [
                str(r + 1),
                str(row.get("timestamp","")),
                f"{icon} {event}",
                str(row.get("file_name","")),
                sev,
                hash_display,
                str(row.get("description","")),
            ]
            for c, txt in enumerate(vals):
                item = QTableWidgetItem(txt)
                if c == 4:
                    item.setForeground(QColor(SEV.get(sev,"#94a3b8")))
                elif c == 2:
                    item.setForeground(QColor("#60a5fa"))
                elif c == 5:
                    item.setForeground(QColor("#475569") if not hash_val else QColor("#7dd3fc"))
                    if hash_val:
                        item.setToolTip(hash_val)
                else:
                    item.setForeground(QColor("#e2e8f0"))
                self.table.setItem(r, c, item)

        self.count_label.setText(f"{len(rows)} event(s) shown")

    def _clear(self):
        import sqlite3
        conn = sqlite3.connect(str(Path.home()/"SecureTransfer"/"audit.db"))
        conn.execute("DELETE FROM audit_log")
        conn.execute("DELETE FROM dlp_events")
        conn.commit(); conn.close()
        self._refresh()
