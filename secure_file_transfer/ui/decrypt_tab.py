"""
Decrypt Tab – Pick from vault or browse, enter password, done
"""
import os
import sys
from pathlib import Path
from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QLineEdit, QFileDialog,
    QTextEdit, QFrame, QListWidget, QListWidgetItem,
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal

from core.encryption import decrypt_file, list_encrypted_files, ENCRYPTED_FOLDER, DECRYPTED_FOLDER


class DecWorker(QThread):
    done  = pyqtSignal(dict)
    error = pyqtSignal(str)
    def __init__(self, path, pwd): super().__init__(); self.path=path; self.pwd=pwd
    def run(self):
        try:    self.done.emit(decrypt_file(self.path, self.pwd))
        except Exception as e: self.error.emit(str(e))


class DecryptTab(QWidget):
    def __init__(self, db):
        super().__init__()
        self.db = db
        self._selected_path = ""
        self._build()

    def _build(self):
        root = QHBoxLayout(self); root.setContentsMargins(0,0,0,0); root.setSpacing(0)

        # ── Left: vault picker ─────────────────────────────────────────
        left = QWidget(); left.setObjectName("VaultPanel"); left.setFixedWidth(320)
        lv   = QVBoxLayout(left); lv.setContentsMargins(20, 24, 16, 24); lv.setSpacing(10)

        t = QLabel("🗂  Your Encrypted Vault"); t.setObjectName("VaultTitle")
        lv.addWidget(t)
        s = QLabel("Click a file below to select it for decryption.")
        s.setObjectName("SectionSub"); s.setWordWrap(True)
        lv.addWidget(s)

        self.vault_list = QListWidget(); self.vault_list.setObjectName("VaultList")
        self.vault_list.itemClicked.connect(self._vault_select)
        lv.addWidget(self.vault_list)

        btn_row = QHBoxLayout(); btn_row.setSpacing(8)
        refresh_btn = QPushButton("🔄 Refresh"); refresh_btn.setObjectName("OutlineBtn")
        refresh_btn.clicked.connect(self._refresh_vault)
        open_btn = QPushButton("📁 Open"); open_btn.setObjectName("OutlineBtn")
        open_btn.clicked.connect(self._open_vault)
        btn_row.addWidget(refresh_btn); btn_row.addWidget(open_btn)
        lv.addLayout(btn_row)

        # ── Right: decrypt form ────────────────────────────────────────
        right = QWidget(); right.setObjectName("FormPanel")
        rv    = QVBoxLayout(right); rv.setContentsMargins(24, 24, 28, 24); rv.setSpacing(16)

        t2 = QLabel("Decrypt a File"); t2.setObjectName("SectionTitle")
        rv.addWidget(t2)
        sub = QLabel("Decrypted files are saved to your Decrypted Files folder automatically.")
        sub.setObjectName("SectionSub"); sub.setWordWrap(True)
        rv.addWidget(sub)
        rv.addWidget(self._sep())

        # Selected file display
        rv.addWidget(self._lbl("Selected Encrypted File"))
        sel_row = QHBoxLayout(); sel_row.setSpacing(8)
        self.sel_field = QLineEdit(); self.sel_field.setReadOnly(True)
        self.sel_field.setPlaceholderText("Select from vault  –or–  browse…")
        browse_btn = QPushButton("Browse"); browse_btn.setObjectName("BrowseBtn"); browse_btn.setFixedWidth(88)
        browse_btn.clicked.connect(self._browse)
        sel_row.addWidget(self.sel_field); sel_row.addWidget(browse_btn)
        rv.addLayout(sel_row)

        # Output folder
        rv.addWidget(self._lbl("Save Decrypted File To"))
        out_row = QHBoxLayout(); out_row.setSpacing(8)
        self.out_field = QLineEdit(); self.out_field.setText(str(DECRYPTED_FOLDER))
        out_browse = QPushButton("Change"); out_browse.setObjectName("BrowseBtn"); out_browse.setFixedWidth(88)
        out_browse.clicked.connect(self._browse_out)
        out_row.addWidget(self.out_field); out_row.addWidget(out_browse)
        rv.addLayout(out_row)

        # Password
        rv.addWidget(self._lbl("Password"))
        self.pwd = QLineEdit(); self.pwd.setEchoMode(QLineEdit.Password)
        self.pwd.setPlaceholderText("Enter decryption password…")
        rv.addWidget(self.pwd)

        # Decrypt button
        self.btn = QPushButton("🔓  Decrypt File")
        self.btn.setObjectName("SuccessBtn"); self.btn.setFixedHeight(46)
        self.btn.clicked.connect(self._decrypt)
        rv.addWidget(self.btn)

        # Output info box
        rv.addWidget(self._sep())
        self.result_box = QFrame(); self.result_box.setObjectName("ResultBox")
        self.result_box.hide()
        rb_v = QVBoxLayout(self.result_box); rb_v.setContentsMargins(14,10,14,10)
        self.res_title = QLabel("✅  File decrypted successfully"); self.res_title.setObjectName("ResTitle")
        self.res_path  = QLabel(); self.res_path.setObjectName("ResPath"); self.res_path.setWordWrap(True)
        self.res_size  = QLabel(); self.res_size.setObjectName("ResSub")
        rb_v.addWidget(self.res_title); rb_v.addWidget(self.res_path); rb_v.addWidget(self.res_size)
        rv.addWidget(self.result_box)

        self.err_label = QLabel(); self.err_label.setObjectName("ErrLabel")
        self.err_label.setWordWrap(True); self.err_label.hide()
        rv.addWidget(self.err_label)
        rv.addStretch()

        root.addWidget(left)
        root.addWidget(right, 1)
        self._refresh_vault()

    def _lbl(self, t): l = QLabel(t); l.setObjectName("FieldLabel"); return l
    def _sep(self):    s = QFrame(); s.setFrameShape(QFrame.HLine); s.setObjectName("Separator"); return s

    def _refresh_vault(self):
        self.vault_list.clear()
        for f in list_encrypted_files():
            item = QListWidgetItem(f"🔒  {f['name']}\n     {f['size_kb']} KB")
            item.setData(Qt.UserRole, f["path"])
            self.vault_list.addItem(item)
        if self.vault_list.count() == 0:
            self.vault_list.addItem("  No encrypted files in vault yet.")

    def _vault_select(self, item):
        path = item.data(Qt.UserRole)
        if path:
            self._selected_path = path
            self.sel_field.setText(Path(path).name)
            self.err_label.hide(); self.result_box.hide()

    def _browse(self):
        p, _ = QFileDialog.getOpenFileName(self, "Select encrypted file",
                                            str(ENCRYPTED_FOLDER), "Encrypted Files (*.enc)")
        if p:
            self._selected_path = p
            self.sel_field.setText(Path(p).name)
            self.err_label.hide(); self.result_box.hide()

    def _browse_out(self):
        p = QFileDialog.getExistingDirectory(self, "Select output folder", str(DECRYPTED_FOLDER))
        if p: self.out_field.setText(p)

    def _decrypt(self):
        path = self._selected_path
        pwd  = self.pwd.text()
        out  = self.out_field.text().strip() or None

        self.err_label.hide(); self.result_box.hide()

        if not path: return self._show_err("Please select an encrypted file.")
        if not pwd:  return self._show_err("Please enter the password.")

        self.btn.setEnabled(False); self.btn.setText("Decrypting…")
        self._w = DecWorker(path, pwd)
        self._w.done.connect(lambda r: self._on_done(r))
        self._w.error.connect(lambda e: self._on_err(e))
        self._w.start()

    def _on_done(self, info):
        self.btn.setEnabled(True); self.btn.setText("🔓  Decrypt File")
        self.result_box.show()
        self.res_path.setText(f"Saved to:  {info['decrypted_to']}")
        self.res_size.setText(f"Size: {info['size']:,} bytes  ·  Integrity: {info['integrity']}")
        self.db.log("decrypted", f"Decrypted '{info['original_name']}'", info['original_name'])
        self.pwd.clear()

    def _on_err(self, msg):
        self.btn.setEnabled(True); self.btn.setText("🔓  Decrypt File")
        self._show_err(msg)

    def _show_err(self, msg):
        self.err_label.setText(f"❌  {msg}")
        self.err_label.show()

    def _open_vault(self):
        ENCRYPTED_FOLDER.mkdir(parents=True, exist_ok=True)
        p = str(ENCRYPTED_FOLDER)
        if sys.platform == "win32":    os.startfile(p)
        elif sys.platform == "darwin": os.system(f'open "{p}"')
        else:                          os.system(f'xdg-open "{p}"')
