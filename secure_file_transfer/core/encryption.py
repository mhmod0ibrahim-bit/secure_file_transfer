"""
Encryption Engine - AES-256-GCM
All encrypted files are saved to ~/SecureTransfer/Encrypted_Files/
"""

import os
import hashlib
import base64
from pathlib import Path
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256, HMAC

# ── Fixed output folder (created automatically) ──────────────────────────────
ENCRYPTED_FOLDER = Path.home() / "SecureTransfer" / "Encrypted_Files"
DECRYPTED_FOLDER = Path.home() / "SecureTransfer" / "Decrypted_Files"

MAGIC    = b"SFTV1\x00"
SALT_SZ  = 32
NONCE_SZ = 16
TAG_SZ   = 16
KEY_SZ   = 32
KDF_ITER = 200_000


def _ensure_folders():
    ENCRYPTED_FOLDER.mkdir(parents=True, exist_ok=True)
    DECRYPTED_FOLDER.mkdir(parents=True, exist_ok=True)


def _derive_key(password: str, salt: bytes) -> bytes:
    return PBKDF2(
        password.encode(), salt,
        dkLen=KEY_SZ, count=KDF_ITER,
        prf=lambda p, s: HMAC.new(p, s, SHA256).digest(),
    )


def encrypt_file(src_path: str, password: str) -> dict:
    """
    Encrypt file → saved to ENCRYPTED_FOLDER/<original_name>.enc
    Returns info dict.
    """
    _ensure_folders()
    src  = Path(src_path)
    dest = ENCRYPTED_FOLDER / (src.name + ".enc")

    # avoid overwrite — append counter if needed
    counter = 1
    while dest.exists():
        dest = ENCRYPTED_FOLDER / f"{src.stem}_{counter}{src.suffix}.enc"
        counter += 1

    salt  = get_random_bytes(SALT_SZ)
    nonce = get_random_bytes(NONCE_SZ)
    key   = _derive_key(password, salt)

    plaintext          = src.read_bytes()
    cipher             = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag    = cipher.encrypt_and_digest(plaintext)

    # Store original filename length + filename so we can restore it on decrypt
    orig_name_bytes = src.name.encode("utf-8")
    name_len        = len(orig_name_bytes).to_bytes(2, "big")

    with open(dest, "wb") as f:
        f.write(MAGIC)
        f.write(salt)
        f.write(nonce)
        f.write(tag)
        f.write(name_len)
        f.write(orig_name_bytes)
        f.write(ciphertext)

    file_hash = hashlib.sha256(dest.read_bytes()).hexdigest()

    return {
        "status":           "success",
        "original_file":    src.name,
        "original_size":    len(plaintext),
        "encrypted_file":   str(dest),
        "encrypted_size":   dest.stat().st_size,
        "saved_to":         str(ENCRYPTED_FOLDER),
        "hash_sha256":      file_hash,
        "algorithm":        "AES-256-GCM",
        "kdf":              "PBKDF2-HMAC-SHA256",
        "kdf_iterations":   KDF_ITER,
    }


def decrypt_file(enc_path: str, password: str, custom_out_dir: str | None = None) -> dict:
    """
    Decrypt a .enc file → saved to DECRYPTED_FOLDER (or custom_out_dir).
    """
    _ensure_folders()
    enc = Path(enc_path)
    if not enc.exists():
        raise FileNotFoundError(f"File not found: {enc_path}")

    data = enc.read_bytes()

    # validate magic
    if data[:len(MAGIC)] != MAGIC:
        raise ValueError("Not a valid SecureTransfer encrypted file.")

    off      = len(MAGIC)
    salt     = data[off:off+SALT_SZ];    off += SALT_SZ
    nonce    = data[off:off+NONCE_SZ];   off += NONCE_SZ
    tag      = data[off:off+TAG_SZ];     off += TAG_SZ
    name_len = int.from_bytes(data[off:off+2], "big"); off += 2
    orig_name= data[off:off+name_len].decode("utf-8"); off += name_len
    cipher_bytes = data[off:]

    key    = _derive_key(password, salt)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    try:
        plaintext = cipher.decrypt_and_verify(cipher_bytes, tag)
    except ValueError:
        raise ValueError("Wrong password or corrupted file.")

    out_dir = Path(custom_out_dir) if custom_out_dir else DECRYPTED_FOLDER
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / orig_name

    counter = 1
    while out_path.exists():
        out_path = out_dir / f"{Path(orig_name).stem}_{counter}{Path(orig_name).suffix}"
        counter += 1

    out_path.write_bytes(plaintext)

    return {
        "status":       "success",
        "original_name": orig_name,
        "decrypted_to": str(out_path),
        "size":         len(plaintext),
        "integrity":    "verified ✓",
    }


def list_encrypted_files() -> list[dict]:
    """List all .enc files in the encrypted folder."""
    _ensure_folders()
    files = []
    for f in sorted(ENCRYPTED_FOLDER.glob("*.enc")):
        stat = f.stat()
        files.append({
            "name":     f.name,
            "path":     str(f),
            "size_kb":  round(stat.st_size / 1024, 1),
            "modified": stat.st_mtime,
        })
    return files


def get_file_hash(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()
