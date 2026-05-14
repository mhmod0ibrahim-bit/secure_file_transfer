"""
Operations Log Tab
Full searchable log with PDF export button
"""
import os
import sys
from pathlib import Path
from datetime import datetime
from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QLineEdit, QTableWidget,
    QTableWidgetItem, QHeaderView, QFrame,
    QComboBox, QMessageBox,
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal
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


class ReportWorker(QThread):
    done  = pyqtSignal(str)
    error = pyqtSignal(str)
    def __init__(self, db, rtype): super().__init__(); self.db=db; self.rtype=rtype
    def run(self):
        try:
            from core.report_generator import generate_report
            path = generate_report(self.db, self.rtype)
            self.done.emit(path)
        except Exception as e:
            self.error.emit(str(e))


class OperationsTab(QWidget):
    def __init__(self, db):
        super().__init__()
        self.db = db
        self._build()

    def _build(self):
        v = QVBoxLayout(self)
        v.setContentsMargins(28, 24, 28, 24)
        v.setSpacing(12)

        # Title
        t = QLabel("Operations Log"); t.setObjectName("SectionTitle")
        v.addWidget(t)
        s = QLabel("Complete searchable log of all system operations with PDF export.")
        s.setObjectName("SectionSub")
        v.addWidget(s)
        v.addWidget(self._sep())

        # ── Toolbar ────────────────────────────────────────────────────
        bar = QHBoxLayout(); bar.setSpacing(10)

        bar.addWidget(self._lbl("Search:"))
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search by file, event, or description…")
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
            "⚠️  High/Critical",
        ])
        self.filter_combo.currentIndexChanged.connect(self._refresh)
        self.filter_combo.setFixedWidth(170)
        bar.addWidget(self.filter_combo)

        ref_btn = QPushButton("🔄 Refresh"); ref_btn.setObjectName("OutlineBtn")
        ref_btn.clicked.connect(self._refresh)
        bar.addWidget(ref_btn)

        clr_btn = QPushButton("🗑 Clear"); clr_btn.setObjectName("DangerBtn")
        clr_btn.clicked.connect(self._clear)
        bar.addWidget(clr_btn)

        v.addLayout(bar)

        # ── Table ──────────────────────────────────────────────────────
        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(
            ["#", "Timestamp", "Event", "File", "Severity", "Description"]
        )
        h = self.table.horizontalHeader()
        h.setSectionResizeMode(5, QHeaderView.Stretch)
        h.setDefaultSectionSize(110)
        self.table.setColumnWidth(0, 44)
        self.table.setColumnWidth(2, 130)
        self.table.setColumnWidth(3, 150)
        self.table.setColumnWidth(4, 80)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setObjectName("AuditTable")
        self.table.setFont(QFont("JetBrains Mono", 9))
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        v.addWidget(self.table)

        # ── Stats row ──────────────────────────────────────────────────
        v.addWidget(self._sep())
        stats_row = QHBoxLayout(); stats_row.setSpacing(20)
        self.count_label = QLabel("0 events shown")
        self.count_label.setObjectName("SectionSub")
        stats_row.addWidget(self.count_label)
        stats_row.addStretch()

        # PDF Export buttons
        for label, rtype in [
            ("📄 Export Full Report", "full"),
            ("📋 Export Audit Log",   "audit"),
            ("🛡 Export DLP Report",  "dlp"),
        ]:
            btn = QPushButton(label)
            btn.setObjectName("OutlineBtn")
            btn.setProperty("report_type", rtype)
            btn.clicked.connect(self._export_pdf)
            stats_row.addWidget(btn)

        v.addLayout(stats_row)

        # Status label
        self.status_label = QLabel()
        self.status_label.setObjectName("SectionSub")
        self.status_label.setWordWrap(True)
        self.status_label.hide()
        v.addWidget(self.status_label)

        self._refresh()

    def _lbl(self, t): l = QLabel(t); l.setObjectName("FieldLabel"); return l
    def _sep(self):    s = QFrame(); s.setFrameShape(QFrame.HLine); s.setObjectName("Separator"); return s

    def _get_filter_search(self):
        """Return (search_term, event_filter) based on combo + search box."""
        search = self.search.text().strip()
        idx    = self.filter_combo.currentIndex()
        event_map = {
            0: "",
            1: "encrypted",
            2: "decrypted",
            3: "dlp_violation",
            4: "share",
            5: "",   # handled separately
        }
        return search, event_map.get(idx, ""), idx

    def _refresh(self):
        search, event_filter, combo_idx = self._get_filter_search()
        rows = self.db.get_logs(limit=500, search=search)

        # Apply event filter
        if event_filter:
            rows = [r for r in rows if event_filter in r.get("event","")]
        # High/Critical filter
        if combo_idx == 5:
            rows = [r for r in rows
                    if r.get("severity","").lower() in ("high","critical")]

        self.table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            event = row.get("event","")
            icon  = EVENT_ICONS.get(event, "•")
            sev   = row.get("severity","info")
            sev_color = QColor(SEV.get(sev,"#94a3b8"))

            vals = [
                str(r + 1),
                str(row.get("timestamp","")),
                f"{icon} {event}",
                str(row.get("file_name","")),
                str(sev),
                str(row.get("description","")),
            ]
            for c, txt in enumerate(vals):
                item = QTableWidgetItem(txt)
                if c == 4:
                    item.setForeground(sev_color)
                elif c == 2:
                    item.setForeground(QColor("#60a5fa"))
                else:
                    item.setForeground(QColor("#e2e8f0"))
                self.table.setItem(r, c, item)

        self.count_label.setText(f"{len(rows)} event(s) shown")

    def _clear(self):
        import sqlite3
        db_path = Path.home() / "SecureTransfer" / "audit.db"
        conn = sqlite3.connect(str(db_path))
        conn.execute("DELETE FROM audit_log")
        conn.execute("DELETE FROM dlp_events")
        conn.commit(); conn.close()
        self._refresh()

    def _export_pdf(self):
        btn = self.sender()
        rtype = btn.property("report_type") or "full"
        self.status_label.setText("⏳  Generating PDF report…")
        self.status_label.show()

        self._report_worker = ReportWorker(self.db, rtype)
        self._report_worker.done.connect(self._on_report_done)
        self._report_worker.error.connect(self._on_report_err)
        self._report_worker.start()

    def _on_report_done(self, path):
        self.status_label.setText(f"✅  Report saved: {path}")
        self.db.log("report_export", f"PDF report exported: {Path(path).name}", severity="info")
        self._refresh()

        # Open the PDF
        p = str(path)
        if sys.platform == "win32":    os.startfile(p)
        elif sys.platform == "darwin": os.system(f'open "{p}"')
        else:                          os.system(f'xdg-open "{p}"')

    def _on_report_err(self, msg):
        self.status_label.setText(f"❌  Report failed: {msg}")
