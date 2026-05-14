"""
Secure Share Tab
- Create encrypted share links with expiration + download limits
- Link appears inline in the form after creation
- No SSL badge
"""
import os
import sys
from pathlib import Path
from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QLineEdit, QFileDialog, QFrame,
    QTableWidget, QTableWidgetItem, QHeaderView,
    QSpinBox, QSizePolicy,
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal
from PyQt5.QtGui import QColor, QFont

from core.secure_share import create_share, list_shares, revoke_share


class ShareWorker(QThread):
    done  = pyqtSignal(dict)
    error = pyqtSignal(str)
    def __init__(self, path, pwd, hours, max_dl):
        super().__init__()
        self.path = path; self.pwd = pwd
        self.hours = hours; self.max_dl = max_dl
    def run(self):
        try:
            self.done.emit(create_share(self.path, self.pwd, self.hours, self.max_dl))
        except Exception as e:
            self.error.emit(str(e))


class SecureShareTab(QWidget):
    def __init__(self, db):
        super().__init__()
        self.db = db
        self._build()

    def _build(self):
        root = QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # ── Left: create share form ───────────────────────────────────
        left = QWidget(); left.setObjectName("FormPanel")
        lv   = QVBoxLayout(left)
        lv.setContentsMargins(28, 24, 24, 24); lv.setSpacing(14)

        # Title
        t = QLabel("Secure File Sharing"); t.setObjectName("SectionTitle")
        lv.addWidget(t)
        sub = QLabel("Generate an encrypted share link with expiration time and download limit.")
        sub.setObjectName("SectionSub"); sub.setWordWrap(True)
        lv.addWidget(sub)
        lv.addWidget(self._sep())

        # File picker
        lv.addWidget(self._lbl("File to Share"))
        fr = QHBoxLayout(); fr.setSpacing(8)
        self.src_field = QLineEdit()
        self.src_field.setPlaceholderText("Select a file to share…")
        self.src_field.setReadOnly(True)
        br = QPushButton("Browse"); br.setObjectName("BrowseBtn"); br.setFixedWidth(88)
        br.clicked.connect(self._browse)
        fr.addWidget(self.src_field); fr.addWidget(br)
        lv.addLayout(fr)

        # Password
        lv.addWidget(self._lbl("Share Password"))
        self.pwd = QLineEdit()
        self.pwd.setEchoMode(QLineEdit.Password)
        self.pwd.setPlaceholderText("Recipient will need this password to download…")
        lv.addWidget(self.pwd)

        # Expiry + max downloads row
        opts = QHBoxLayout(); opts.setSpacing(16)

        exp_col = QVBoxLayout()
        exp_col.addWidget(self._lbl("Expires In"))
        self.expires_spin = QSpinBox()
        self.expires_spin.setRange(1, 720)
        self.expires_spin.setValue(24)
        self.expires_spin.setSuffix(" hours")
        self.expires_spin.setFixedWidth(130)
        exp_col.addWidget(self.expires_spin)
        opts.addLayout(exp_col)

        dl_col = QVBoxLayout()
        dl_col.addWidget(self._lbl("Max Downloads"))
        self.max_dl_spin = QSpinBox()
        self.max_dl_spin.setRange(1, 100)
        self.max_dl_spin.setValue(1)
        self.max_dl_spin.setFixedWidth(100)
        dl_col.addWidget(self.max_dl_spin)
        opts.addLayout(dl_col)
        opts.addStretch()
        lv.addLayout(opts)

        # Make Link button
        self.btn = QPushButton("🔗  Make Link")
        self.btn.setObjectName("PrimaryBtn"); self.btn.setFixedHeight(46)
        self.btn.clicked.connect(self._create_share)
        lv.addWidget(self.btn)

        lv.addWidget(self._sep())

        # ── Link result area — always visible, populated after creation ─
        link_lbl = self._lbl("Share Link")
        lv.addWidget(link_lbl)

        link_row = QHBoxLayout(); link_row.setSpacing(8)
        self.link_field = QLineEdit()
        self.link_field.setReadOnly(True)
        self.link_field.setPlaceholderText("Your share link will appear here…")
        self.link_field.setObjectName("ShareCodeField")
        self.link_field.setFont(QFont("Courier New", 9))
        self.link_field.setFixedHeight(36)

        self.copy_btn = QPushButton("📋  Copy")
        self.copy_btn.setObjectName("OutlineBtn")
        self.copy_btn.setFixedWidth(90)
        self.copy_btn.setFixedHeight(36)
        self.copy_btn.setEnabled(False)
        self.copy_btn.clicked.connect(self._copy_link)

        link_row.addWidget(self.link_field, 1)
        link_row.addWidget(self.copy_btn)
        lv.addLayout(link_row)

        # Info line under the link
        self.link_info = QLabel("")
        self.link_info.setObjectName("SectionSub")
        self.link_info.setWordWrap(True)
        lv.addWidget(self.link_info)

        # Error label
        self.err_label = QLabel(); self.err_label.setObjectName("ErrLabel")
        self.err_label.setWordWrap(True); self.err_label.hide()
        lv.addWidget(self.err_label)

        lv.addStretch()

        # ── Right: active shares ──────────────────────────────────────
        right = QWidget(); right.setObjectName("VaultPanel"); right.setFixedWidth(370)
        rv = QVBoxLayout(right)
        rv.setContentsMargins(16, 24, 20, 24); rv.setSpacing(10)

        vt = QLabel("🔗  Active Shares"); vt.setObjectName("VaultTitle")
        rv.addWidget(vt)

        ref_btn = QPushButton("🔄 Refresh"); ref_btn.setObjectName("OutlineBtn")
        ref_btn.clicked.connect(self._refresh_shares)
        rv.addWidget(ref_btn)

        self.shares_table = QTableWidget(0, 4)
        self.shares_table.setObjectName("AuditTable")
        self.shares_table.setHorizontalHeaderLabels(["File", "Expires", "DLs", "Status"])
        h = self.shares_table.horizontalHeader()
        h.setSectionResizeMode(0, QHeaderView.Stretch)
        h.setDefaultSectionSize(70)
        self.shares_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.shares_table.setFont(QFont("JetBrains Mono", 8))
        self.shares_table.setSelectionBehavior(QTableWidget.SelectRows)
        rv.addWidget(self.shares_table)

        remove_btn = QPushButton("🗑  Remove Selected"); remove_btn.setObjectName("DangerBtn")
        remove_btn.clicked.connect(self._revoke_selected)
        rv.addWidget(remove_btn)

        root.addWidget(left, 1)
        root.addWidget(right)
        self._refresh_shares()

    # ─── helpers ────────────────────────────────────────────────────

    def _lbl(self, t): l = QLabel(t); l.setObjectName("FieldLabel"); return l
    def _sep(self):    s = QFrame(); s.setFrameShape(QFrame.HLine); s.setObjectName("Separator"); return s

    def _browse(self):
        p, _ = QFileDialog.getOpenFileName(self, "Select file to share")
        if p: self.src_field.setText(p)

    def _create_share(self):
        path   = self.src_field.text().strip()
        pwd    = self.pwd.text()
        hours  = self.expires_spin.value()
        max_dl = self.max_dl_spin.value()

        self.err_label.hide()
        self.link_field.clear()
        self.link_info.setText("")
        self.copy_btn.setEnabled(False)

        if not path: return self._show_err("Please select a file.")
        if not pwd:  return self._show_err("Please enter a share password.")

        self.btn.setEnabled(False); self.btn.setText("Creating link…")
        self._w = ShareWorker(path, pwd, hours, max_dl)
        self._w.done.connect(self._on_done)
        self._w.error.connect(self._on_err)
        self._w.start()

    def _on_done(self, info):
        self.btn.setEnabled(True); self.btn.setText("🔗  Make Link")

        # Show link inline
        self.link_field.setText(info["download_url"])
        self.copy_btn.setEnabled(True)
        self.link_info.setText(
            f"✅  Link ready  ·  Expires in {info['expires_hours']}h  ·  "
            f"Max {info['max_downloads']} download(s)  ·  "
            f"Size: {info['size_bytes']:,} bytes"
        )

        self.db.log(
            "share_created",
            f"Created share for '{info['file_name']}' — expires {info['expires'][:19]}",
            info["file_name"], "info"
        )
        self.src_field.clear(); self.pwd.clear()
        self._refresh_shares()

    def _on_err(self, msg):
        self.btn.setEnabled(True); self.btn.setText("🔗  Make Link")
        self._show_err(msg)

    def _show_err(self, msg):
        self.err_label.setText(f"❌  {msg}"); self.err_label.show()

    def _copy_link(self):
        from PyQt5.QtWidgets import QApplication
        txt = self.link_field.text()
        if txt:
            QApplication.clipboard().setText(txt)
            self.copy_btn.setText("✅  Copied!")
            from PyQt5.QtCore import QTimer
            QTimer.singleShot(2000, lambda: self.copy_btn.setText("📋  Copy"))

    def _refresh_shares(self):
        shares = list_shares()
        self.shares_table.setRowCount(len(shares))
        self._share_ids = []
        for r, s in enumerate(shares):
            self._share_ids.append(s["share_id"])
            fname = s["file_name"][:18] + "…" if len(s["file_name"]) > 18 else s["file_name"]
            exp_d = s["expires"][:10]
            dls   = f"{s['downloads']}/{s['max_downloads']}"
            if s["expired"]:      status = "Expired"
            elif not s["active"]: status = "Revoked"
            else:                 status = "Active"

            for c, txt in enumerate([fname, exp_d, dls, status]):
                item = QTableWidgetItem(txt)
                if status == "Active":    item.setForeground(QColor("#4ade80"))
                elif status == "Expired": item.setForeground(QColor("#94a3b8"))
                else:                     item.setForeground(QColor("#f87171"))
                self.shares_table.setItem(r, c, item)

    def _revoke_selected(self):
        row = self.shares_table.currentRow()
        if row < 0 or row >= len(self._share_ids):
            return
        sid = self._share_ids[row]
        revoke_share(sid)
        self.db.log("share_revoked", f"Revoked share {sid[:8]}…", severity="info")
        self._refresh_shares()
