# SecureTransfer DLP 

> Zero-knowledge local file encryption, DLP policy enforcement, secure file sharing, and complete audit reporting — no cloud dependency.

---

## Features

| Feature | Details |
|---|---|
| 🔐 **AES-256-GCM Encryption** | PBKDF2-HMAC-SHA256, 200,000 iterations |
| 🛡 **DLP Policy Engine** | Pattern matching (CC, SSN, API keys, IBAN…) + file-type blocking |
| 🔗 **Secure File Sharing** | Encrypted share tokens, expiration times, download limits |
| 🔒 **SSL/TLS** | Self-signed certificate generated locally via OpenSSL |
| 📋 **Operations Log** | Searchable, filterable log |
| 🗃 **Local Vault** | All encrypted files stored in `~/SecureTransfer/Encrypted_Files/` |

---

## Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

> OpenSSL must be available in `PATH` for SSL certificate generation.
> On Windows: install [OpenSSL for Windows](https://slproweb.com/products/Win32OpenSSL.html).

### 2. Run the app

```bash
python main.py
```

---

## Project Structure

```
secure_transfer/
├── main.py                     # Entry point
├── requirements.txt
├── assets/
│   └── style.qss               # Dark theme stylesheet
├── core/
│   ├── encryption.py           # AES-256-GCM engine
│   ├── dlp_engine.py           # DLP policy + pattern scanner
│   ├── secure_share.py         # Encrypted sharing + SSL server
│   └── report_generator.py     # PDF report generation (reportlab)
├── database/
│   └── db.py                   # SQLite audit + DLP event store
└── ui/
    ├── main_window.py          # Main application window
    ├── encrypt_tab.py          # File encryption UI
    ├── decrypt_tab.py          # File decryption UI
    ├── dlp_tab.py              # DLP scanner UI
    ├── share_tab.py            # Secure sharing UI
    ├── operations_tab.py       # Operations log + PDF export UI
    └── audit_tab.py            # Raw audit log viewer
```

---

## Tabs Overview

### 🔐 Encrypt
Select a file, set a password, optionally run a DLP pre-scan. Encrypted files land in `~/SecureTransfer/Encrypted_Files/`.

### 🔓 Decrypt
Pick from vault or browse. Decrypted files go to `~/SecureTransfer/Decrypted_Files/`.

### 🛡 DLP Scan
Scan any file before sharing. Detects credit cards, SSNs, API keys, IBANs, bulk emails, confidentiality markers, and more.

### 🔗 Secure Share
Create an encrypted, expiring share link. The recipient needs both the **Share Code** and **password** to download the file. SSL/TLS status is shown in the tab.

**Share workflow:**
1. Select file → set password → set expiry and download limit
2. Copy the Share Code (`ID:TOKEN`) and send it to the recipient
3. Recipient opens the app → uses "Receive Share" (or future CLI tool) with the code + password

---

## Security Notes

- All encryption is **local** — no data ever leaves your machine
- Share blobs are stored in `~/SecureTransfer/Shares/` as AES-256-GCM encrypted files
- SSL certificates are self-signed and stored in `~/SecureTransfer/certs/`
- Audit database: `~/SecureTransfer/audit.db` (SQLite)

---

## License

MIT
