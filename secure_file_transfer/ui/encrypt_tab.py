"""
Encrypt Tab – Drag & drop or browse, password, DLP pre-scan
Shows saved encrypted files in the vault panel on the right
"""
import os
from pathlib import Path
from datetime import datetime
from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QLineEdit, QFileDialog, QCheckBox,
    QTextEdit, QFrame, QListWidget, QListWidgetItem,
    QSplitter, QProgressBar, QGroupBox, QSizePolicy,
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal
from PyQt5.QtGui import QFont, QColor

from core.encryption import encrypt_file, list_encrypted_files, ENCRYPTED_FOLDER
from core.dlp_engine import DLPEngine


class EncWorker(QThread):
    done  = pyqtSignal(dict)
    error = pyqtSignal(str)
    def __init__(self, src, pwd): super().__init__(); self.src=src; self.pwd=pwd
    def run(self):
        try:    self.done.emit(encrypt_file(self.src, self.pwd))
        except Exception as e: self.error.emit(str(e))


class EncryptTab(QWidget):
    def __init__(self, db):
        super().__init__()
        self.db  = db
        self.dlp = DLPEngine()
        self._build()

    def _build(self):
        root = QHBoxLayout(self); root.setContentsMargins(0,0,0,0); root.setSpacing(0)

        # ── Left: form ─────────────────────────────────────────────────
        left = QWidget(); left.setObjectName("FormPanel")
        lv   = QVBoxLayout(left); lv.setContentsMargins(28, 24, 24, 24); lv.setSpacing(16)

        # Section title
        t = QLabel("Encrypt a File"); t.setObjectName("SectionTitle")
        lv.addWidget(t)

        sub = QLabel("File will be saved automatically to your Encrypted Files vault.")
        sub.setObjectName("SectionSub"); sub.setWordWrap(True)
        lv.addWidget(sub)

        lv.addWidget(self._sep())

        # File picker
        lv.addWidget(self._field_label("Source File"))
        fr = QHBoxLayout(); fr.setSpacing(8)
        self.src_field = QLineEdit(); self.src_field.setPlaceholderText("Click Browse or drop a file…")
        self.src_field.setReadOnly(True)
        br = QPushButton("Browse"); br.setObjectName("BrowseBtn"); br.setFixedWidth(88)
        br.clicked.connect(self._browse)
        fr.addWidget(self.src_field); fr.addWidget(br)
        lv.addLayout(fr)

        # Password
        lv.addWidget(self._field_label("Password"))
        self.pwd = QLineEdit(); self.pwd.setEchoMode(QLineEdit.Password)
        self.pwd.setPlaceholderText("Enter a strong password…")
        lv.addWidget(self.pwd)

        lv.addWidget(self._field_label("Confirm Password"))
        self.pwd2 = QLineEdit(); self.pwd2.setEchoMode(QLineEdit.Password)
        self.pwd2.setPlaceholderText("Repeat password…")
        lv.addWidget(self.pwd2)

        # DLP checkbox
        self.dlp_chk = QCheckBox("  Run DLP scan before encrypting")
        self.dlp_chk.setChecked(True); self.dlp_chk.setObjectName("DLPCheck")
        lv.addWidget(self.dlp_chk)

        # Progress
        self.prog = QProgressBar(); self.prog.setRange(0,0); self.prog.hide()
        lv.addWidget(self.prog)

        # Encrypt button
        self.btn = QPushButton("🔐  Encrypt & Save to Vault")
        self.btn.setObjectName("PrimaryBtn"); self.btn.setFixedHeight(46)
        self.btn.clicked.connect(self._encrypt)
        lv.addWidget(self.btn)

        # Log
        lv.addWidget(self._sep())
        lv.addWidget(self._field_label("Operation Log"))
        self.log = QTextEdit(); self.log.setReadOnly(True)
        self.log.setObjectName("LogBox"); self.log.setMinimumHeight(200)
        lv.addWidget(self.log)
        lv.addStretch()

        # ── Right: vault panel ─────────────────────────────────────────
        right = QWidget(); right.setObjectName("VaultPanel"); right.setFixedWidth(300)
        rv = QVBoxLayout(right); rv.setContentsMargins(16, 24, 20, 24); rv.setSpacing(10)

        vt = QLabel("🗂  Encrypted Vault"); vt.setObjectName("VaultTitle")
        rv.addWidget(vt)

        vs = QLabel(str(ENCRYPTED_FOLDER)); vs.setObjectName("VaultPath")
        vs.setWordWrap(True)
        rv.addWidget(vs)

        self.vault_list = QListWidget(); self.vault_list.setObjectName("VaultList")
        rv.addWidget(self.vault_list)

        open_btn = QPushButton("📁  Open Folder"); open_btn.setObjectName("OutlineBtn")
        open_btn.clicked.connect(self._open_folder)
        rv.addWidget(open_btn)

        root.addWidget(left, 1)
        root.addWidget(right)
        self._refresh_vault()

    # ─── helpers ───────────────────────────────────────────────────────

    def _field_label(self, txt) -> QLabel:
        l = QLabel(txt); l.setObjectName("FieldLabel"); return l

    def _sep(self) -> QFrame:
        s = QFrame(); s.setFrameShape(QFrame.HLine); s.setObjectName("Separator"); return s

    # ─── actions ───────────────────────────────────────────────────────

    def _browse(self):
        p, _ = QFileDialog.getOpenFileName(self, "Select file to encrypt")
        if p: self.src_field.setText(p)

    def _encrypt(self):
        src = self.src_field.text().strip()
        pwd = self.pwd.text()
        pw2 = self.pwd2.text()

        if not src:
            return self._log_msg("❌  Please select a file.", "err")
        if not pwd:
            return self._log_msg("❌  Password cannot be empty.", "err")
        if pwd != pw2:
            return self._log_msg("❌  Passwords do not match.", "err")

        # DLP scan
        if self.dlp_chk.isChecked():
            res = self.dlp.scan(src)
            for v in res.violations:
                lvl = "err" if v.action.value == "block" else "warn"
                self._log_msg(f"{'🚫' if lvl=='err' else '⚠️'}  DLP [{v.severity.value.upper()}]: {v.description}", lvl)
                self.db.log_dlp(os.path.basename(src), v.rule, v.severity.value, v.action.value, v.description)
            if not res.allowed:
                return self._log_msg("❌  Encryption blocked by DLP policy.", "err")

        self.btn.setEnabled(False); self.prog.show()
        self._worker = EncWorker(src, pwd)
        self._worker.done.connect(self._on_done)
        self._worker.error.connect(self._on_err)
        self._worker.start()

    def _on_done(self, info):
        self.btn.setEnabled(True); self.prog.hide()
        self._log_msg(f"✅  Encrypted → {Path(info['encrypted_file']).name}", "ok")
        self._log_msg(f"     Size: {info['original_size']:,} → {info['encrypted_size']:,} bytes", "info")
        self.db.log("encrypted", f"Encrypted '{info['original_file']}'",
                    info['original_file'], "info", info['hash_sha256'])
        self._refresh_vault()
        self.src_field.clear(); self.pwd.clear(); self.pwd2.clear()

    def _on_err(self, msg):
        self.btn.setEnabled(True); self.prog.hide()
        self._log_msg(f"❌  {msg}", "err")

    def _refresh_vault(self):
        self.vault_list.clear()
        for f in list_encrypted_files():
            item = QListWidgetItem(f"🔒  {f['name']}\n     {f['size_kb']} KB")
            item.setData(Qt.UserRole, f["path"])
            self.vault_list.addItem(item)
        if self.vault_list.count() == 0:
            self.vault_list.addItem("No encrypted files yet.")

    def _open_folder(self):
        import sys
        ENCRYPTED_FOLDER.mkdir(parents=True, exist_ok=True)
        p = str(ENCRYPTED_FOLDER)
        if sys.platform == "win32":   os.startfile(p)
        elif sys.platform == "darwin": os.system(f'open "{p}"')
        else:                          os.system(f'xdg-open "{p}"')

    def _log_msg(self, msg, level="info"):
        c = {"err":"#f87171","warn":"#fbbf24","ok":"#4ade80","info":"#94a3b8"}
        self.log.append(f'<span style="color:{c.get(level,"#94a3b8")}">{msg}</span>')
