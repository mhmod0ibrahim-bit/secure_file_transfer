"""
SecureTransfer DLP – Main Window
Clean, modern PyQt5 interface
"""
import os
import sys
from pathlib import Path
from PyQt5.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QTabWidget, QStatusBar,
    QFrame, QSizePolicy,
)
from PyQt5.QtCore import Qt, QTimer
from PyQt5.QtGui import QFont, QIcon

from database.db import Database
from ui.encrypt_tab    import EncryptTab
from ui.decrypt_tab    import DecryptTab
from ui.dlp_tab        import DLPTab
from ui.share_tab      import SecureShareTab
from ui.log_tab        import LogTab


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.db = Database()
        self._build()
        self._refresh_stats()
        QTimer(self, timeout=self._refresh_stats, interval=8000).start()
        # Pre-generate SSL cert in background
        try:
            from core.secure_share import generate_self_signed_cert
            generate_self_signed_cert()
        except Exception:
            pass

    def _build(self):
        self.setWindowTitle("Secure Transfer")
        self.setMinimumSize(950, 680)
        self.resize(1060, 720)

        root = QWidget(); self.setCentralWidget(root)
        vbox = QVBoxLayout(root)
        vbox.setContentsMargins(0, 0, 0, 0)
        vbox.setSpacing(0)

        vbox.addWidget(self._header())

        # ── Stats bar ──────────────────────────────────────────────────
        self._stats_bar = self._build_stats_bar()
        vbox.addWidget(self._stats_bar)

        # ── Tabs ───────────────────────────────────────────────────────
        self.tabs = QTabWidget()
        self.tabs.setObjectName("MainTabs")

        self.enc_tab    = EncryptTab(self.db)
        self.dec_tab    = DecryptTab(self.db)
        self.dlp_tab    = DLPTab(self.db)
        self.share_tab  = SecureShareTab(self.db)
        self.log_tab    = LogTab(self.db)

        self.tabs.addTab(self.enc_tab,   "  🔐  Encrypt  ")
        self.tabs.addTab(self.dec_tab,   "  🔓  Decrypt  ")
        self.tabs.addTab(self.dlp_tab,   "  🛡  DLP Scan  ")
        self.tabs.addTab(self.share_tab, "  🔗  Secure Share  ")
        self.tabs.addTab(self.log_tab,   "  📋  System Log  ")

        vbox.addWidget(self.tabs)

        # Status bar
        sb = QStatusBar(); self.setStatusBar(sb)
        sb.showMessage("Ready  ·  AES-256-GCM  ·  PBKDF2-HMAC-SHA256")

    def _header(self) -> QWidget:
        h = QFrame(); h.setObjectName("Header"); h.setFixedHeight(64)
        row = QHBoxLayout(h); row.setContentsMargins(24, 0, 24, 0)

        icon = QLabel("🔒"); icon.setObjectName("HeaderIcon")
        title = QLabel("Secure <span style='color:#60a5fa'>Transfer</span>")
        title.setObjectName("HeaderTitle"); title.setTextFormat(Qt.RichText)

        row.addWidget(icon)
        row.addWidget(title)
        row.addStretch()

        badge = QLabel("AES-256-GCM · Zero-Knowledge · Local-First")
        badge.setObjectName("HeaderBadge")
        row.addWidget(badge)
        return h

    def _build_stats_bar(self) -> QWidget:
        bar = QFrame(); bar.setObjectName("StatsBar"); bar.setFixedHeight(48)
        row = QHBoxLayout(bar); row.setContentsMargins(24, 0, 24, 0); row.setSpacing(0)

        self._s_enc  = self._stat_widget("Encrypted", "0", "enc")
        self._s_dec  = self._stat_widget("Decrypted", "0", "dec")
        self._s_dlp  = self._stat_widget("DLP Blocks", "0", "dlp")
        self._s_tot  = self._stat_widget("Total Events", "0", "tot")

        for w in [self._s_enc, self._s_dec, self._s_dlp, self._s_tot]:
            row.addWidget(w)
            row.addWidget(self._divider())
        row.addStretch()

        folder_btn = QPushButton("📁  Open Vault Folder")
        folder_btn.setObjectName("FolderBtn")
        folder_btn.clicked.connect(self._open_vault)
        row.addWidget(folder_btn)
        return bar

    def _stat_widget(self, label: str, value: str, key: str) -> QWidget:
        w   = QWidget(); w.setFixedWidth(130)
        row = QHBoxLayout(w); row.setContentsMargins(8, 0, 8, 0); row.setSpacing(6)
        num = QLabel(value); num.setObjectName("StatNum")
        lbl = QLabel(label); lbl.setObjectName("StatLabel")
        row.addWidget(num); row.addWidget(lbl)
        setattr(self, f"_num_{key}", num)
        return w

    def _divider(self) -> QFrame:
        d = QFrame(); d.setFrameShape(QFrame.VLine)
        d.setObjectName("StatDivider"); d.setFixedHeight(28)
        return d

    def _refresh_stats(self):
        s = self.db.stats()
        self._num_enc.setText(str(s["encrypted"]))
        self._num_dec.setText(str(s["decrypted"]))
        self._num_dlp.setText(str(s["dlp_blocks"]))
        self._num_tot.setText(str(s["total"]))

    def _open_vault(self):
        vault = Path.home() / "SecureTransfer"
        vault.mkdir(exist_ok=True)
        if sys.platform == "win32":
            os.startfile(str(vault))
        elif sys.platform == "darwin":
            os.system(f'open "{vault}"')
        else:
            os.system(f'xdg-open "{vault}"')
