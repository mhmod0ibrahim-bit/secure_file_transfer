"""
DLP Policy Engine - Pattern matching + file-type blocking
"""
import re
import os
from pathlib import Path
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Severity(Enum):
    LOW      = "low"
    MEDIUM   = "medium"
    HIGH     = "high"
    CRITICAL = "critical"


class Action(Enum):
    ALLOW = "allow"
    WARN  = "warn"
    BLOCK = "block"


@dataclass
class Violation:
    rule:        str
    description: str
    severity:    Severity
    action:      Action
    samples:     list[str] = field(default_factory=list)


@dataclass
class ScanResult:
    allowed:    bool
    violations: list[Violation] = field(default_factory=list)
    warnings:   list[str]       = field(default_factory=list)

    @property
    def blocked(self): return [v for v in self.violations if v.action == Action.BLOCK]
    @property
    def risk_level(self):
        if any(v.severity == Severity.CRITICAL for v in self.violations): return "CRITICAL"
        if any(v.severity == Severity.HIGH      for v in self.violations): return "HIGH"
        if any(v.severity == Severity.MEDIUM    for v in self.violations): return "MEDIUM"
        if self.violations: return "LOW"
        return "CLEAN"


PATTERNS = {
    "credit_card":  ("\\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\\b",
                     "Credit card number", Severity.CRITICAL, Action.BLOCK, 1),
    "ssn":          ("\\b\\d{3}-\\d{2}-\\d{4}\\b",
                     "Social Security Number (SSN)", Severity.CRITICAL, Action.BLOCK, 1),
    "api_key":      ("(?i)(api[_-]?key|secret[_-]?key|access[_-]?token)\\s*[:=]\\s*['\"]?[\\w\\-]{16,}",
                     "API key / secret token", Severity.HIGH, Action.BLOCK, 1),
    "password":     ("(?i)(password|passwd|pwd)\\s*[:=]\\s*\\S+",
                     "Hardcoded password", Severity.HIGH, Action.BLOCK, 1),
    "iban":         ("\\b[A-Z]{2}[0-9]{2}[A-Z0-9]{4}[0-9]{7}(?:[A-Z0-9]{0,16})\\b",
                     "IBAN bank account number", Severity.HIGH, Action.BLOCK, 1),
    "emails_bulk":  ("\\b[\\w.+-]+@[\\w-]+\\.[a-zA-Z]{2,}\\b",
                     "Bulk email addresses (possible PII)", Severity.MEDIUM, Action.WARN, 5),
    "ip_address":   ("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b",
                     "IP addresses (network topology)", Severity.LOW, Action.WARN, 3),
    "confidential": ("(?i)\\b(confidential|top secret|classified|do not distribute)\\b",
                     "Confidentiality marker", Severity.HIGH, Action.WARN, 1),
}

BLOCKED_EXTENSIONS  = {".exe",".dll",".bat",".cmd",".ps1",".vbs",".sh",".msi",".com",".scr"}
SENSITIVE_EXTENSIONS= {".key",".pem",".pfx",".p12",".ppk",".kdbx",".keystore"}
TEXT_EXTENSIONS     = {".txt",".csv",".json",".xml",".html",".md",".py",".js",
                       ".ts",".java",".c",".cpp",".sql",".yaml",".yml",".log",".env"}


class DLPEngine:
    def scan(self, file_path: str, recipient: str = "") -> ScanResult:
        path       = Path(file_path)
        violations = []
        warnings   = []

        # Extension check
        ext = path.suffix.lower()
        if ext in BLOCKED_EXTENSIONS:
            violations.append(Violation(
                "blocked_ext", f"Executable/script file type '{ext}' is blocked",
                Severity.CRITICAL, Action.BLOCK, [ext]
            ))
        elif ext in SENSITIVE_EXTENSIONS:
            warnings.append(f"File type '{ext}' contains cryptographic material — handle carefully")

        # File size
        size_mb = path.stat().st_size / (1024*1024)
        if size_mb > 500:
            warnings.append(f"File size {size_mb:.1f} MB exceeds 500 MB policy limit")

        # Content scan
        if ext in TEXT_EXTENSIONS:
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
                for rule, (regex, desc, sev, act, min_m) in PATTERNS.items():
                    matches = re.findall(regex, text)
                    if len(matches) >= min_m:
                        violations.append(Violation(rule, desc, sev, act,
                                          [str(m)[:20] for m in matches[:3]]))
            except Exception:
                pass

        blocked = any(v.action == Action.BLOCK for v in violations)
        return ScanResult(allowed=not blocked, violations=violations, warnings=warnings)
