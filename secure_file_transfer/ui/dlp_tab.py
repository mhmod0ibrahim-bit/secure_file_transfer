"""DLP Scanner Tab"""
import os
from pathlib import Path
from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QLineEdit, QFileDialog, QFrame,
    QTableWidget, QTableWidgetItem, QHeaderView,
)
from PyQt5.QtCore import Qt
from PyQt5.QtGui import QColor
from core.dlp_engine import DLPEngine, Action, Severity

SEV_COLOR = {
    "critical": "#f87171", "high": "#fb923c",
    "medium":   "#fbbf24", "low":  "#60a5fa",
}
RISK_BG = {
    "CRITICAL": "#7f1d1d", "HIGH": "#7c2d12",
    "MEDIUM":   "#713f12", "LOW":  "#1e3a5f", "CLEAN": "#14532d",
}


class DLPTab(QWidget):
    def __init__(self, db):
        super().__init__()
        self.db = db; self.dlp = DLPEngine()
        self._build()

    def _build(self):
        v = QVBoxLayout(self); v.setContentsMargins(28, 24, 28, 24); v.setSpacing(14)

        t = QLabel("DLP File Scanner"); t.setObjectName("SectionTitle")
        v.addWidget(t)
        s = QLabel("Scan any file for sensitive data before sharing or sending.")
        s.setObjectName("SectionSub")
        v.addWidget(s)
        v.addWidget(self._sep())

        # File row
        fr = QHBoxLayout(); fr.setSpacing(8)
        fr.addWidget(QLabel("File:").also(lambda l: l.setObjectName("FieldLabel")) if False else self._lbl("File:"))
        self.path_field = QLineEdit(); self.path_field.setReadOnly(True)
        self.path_field.setPlaceholderText("Select a file to scan…")
        br = QPushButton("Browse"); br.setObjectName("BrowseBtn"); br.setFixedWidth(88)
        br.clicked.connect(self._browse)
        self.scan_btn = QPushButton("🛡  Scan File"); self.scan_btn.setObjectName("PrimaryBtn")
        self.scan_btn.setFixedHeight(38); self.scan_btn.clicked.connect(self._scan)
        fr.addWidget(self.path_field); fr.addWidget(br); fr.addWidget(self.scan_btn)
        v.addLayout(fr)

        # Risk banner
        self.banner = QLabel("Select a file and click Scan.")
        self.banner.setObjectName("RiskBanner"); self.banner.setAlignment(Qt.AlignCenter)
        self.banner.setFixedHeight(44); self.banner.hide()
        v.addWidget(self.banner)

        # Violations table
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Rule", "Severity", "Action", "Description"])
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(3, QHeaderView.Stretch)
        hdr.setDefaultSectionSize(130)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setObjectName("DLPTable")
        v.addWidget(self.table)

        # Warnings
        self.warn_label = QLabel(); self.warn_label.setObjectName("WarnLabel")
        self.warn_label.setWordWrap(True); self.warn_label.hide()
        v.addWidget(self.warn_label)

    def _lbl(self, t): l = QLabel(t); l.setObjectName("FieldLabel"); return l
    def _sep(self):    s = QFrame(); s.setFrameShape(QFrame.HLine); s.setObjectName("Separator"); return s

    def _browse(self):
        p, _ = QFileDialog.getOpenFileName(self, "Select file to scan")
        if p: self.path_field.setText(p)

    def _scan(self):
        path = self.path_field.text().strip()
        if not path or not os.path.exists(path):
            return
        res = self.dlp.scan(path)
        fname = os.path.basename(path)

        # Banner
        self.banner.show()
        self.banner.setText(f"  Risk Level: {res.risk_level}   –   {'✅ Transfer Allowed' if res.allowed else '🚫 Transfer BLOCKED'}")
        bg = RISK_BG.get(res.risk_level, "#14532d")
        self.banner.setStyleSheet(f"background:{bg};color:white;border-radius:6px;font-weight:700;font-size:11pt;")

        # Table
        self.table.setRowCount(len(res.violations))
        for r, v in enumerate(res.violations):
            items = [v.rule, v.severity.value, v.action.value, v.description]
            for c, txt in enumerate(items):
                item = QTableWidgetItem(txt)
                if c == 1: item.setForeground(QColor(SEV_COLOR.get(v.severity.value, "#94a3b8")))
                if c == 2 and v.action == Action.BLOCK: item.setForeground(QColor("#f87171"))
                self.table.setItem(r, c, item)
            # Log
            self.db.log_dlp(fname, v.rule, v.severity.value, v.action.value, v.description)

        # Warnings
        if res.warnings:
            self.warn_label.setText("⚠️  " + "  |  ".join(res.warnings))
            self.warn_label.show()
        else:
            self.warn_label.hide()
