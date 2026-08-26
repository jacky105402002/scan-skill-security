#!/usr/bin/env python3
"""Static triage scanner for untrusted Codex skills.

This program reads files or Git blobs. It never imports or executes target code,
follows symlinks, extracts archives, or invokes a shell.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import io
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import urllib.parse
import zipfile
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Iterable


SCANNER_VERSION = "1.0.1"
DEFAULT_MAX_BYTES = 25 * 1024 * 1024
DEFAULT_MAX_FILES = 10_000
DEFAULT_MAX_TOTAL_BYTES = 1024 * 1024 * 1024
DEFAULT_MAX_FINDINGS = 5_000
DEFAULT_GIT_TIMEOUT_SECONDS = 30
MAX_GIT_TREE_BYTES = 64 * 1024 * 1024
MAX_GIT_METADATA_ENTRIES = 100_000
MAX_ARCHIVE_ENTRIES = 10_000
MAX_ARCHIVE_CENTRAL_DIRECTORY_BYTES = 16 * 1024 * 1024
IO_CHUNK_BYTES = 1024 * 1024
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
RUNNABLE_EXTENSIONS = {
    ".app", ".bat", ".class", ".cmd", ".com", ".cpl", ".dll", ".dylib",
    ".exe", ".hta", ".jar", ".js", ".jse", ".lnk", ".mjs", ".msi",
    ".pif", ".ps1", ".py", ".scr", ".sh", ".so", ".vbe", ".vbs",
    ".wasm", ".wsf", ".xll",
}
HIGH_RISK_RUNNABLE_EXTENSIONS = {
    ".app", ".class", ".com", ".cpl", ".dll", ".dylib", ".exe", ".hta",
    ".jar", ".lnk", ".msi", ".pif", ".scr", ".so", ".wasm", ".xll",
}
SCRIPT_EXTENSIONS = {
    ".bat", ".cmd", ".js", ".jse", ".jsx", ".mjs", ".php", ".pl",
    ".ps1", ".py", ".rb", ".sh", ".ts", ".tsx", ".vbe", ".vbs", ".wsf",
}
TEXT_EXTENSIONS = {
    ".cfg", ".conf", ".css", ".csv", ".env", ".gitignore", ".htm",
    ".html", ".ini", ".json", ".md", ".rst", ".svg", ".toml", ".txt",
    ".xml", ".yaml", ".yml",
} | SCRIPT_EXTENSIONS
DEPENDENCY_MANIFESTS = {
    "cargo.lock", "cargo.toml", "composer.json", "composer.lock", "gemfile",
    "gemfile.lock", "go.mod", "go.sum", "package-lock.json", "package.json",
    "pipfile", "pipfile.lock", "pnpm-lock.yaml", "poetry.lock", "pyproject.toml",
    "requirements.txt", "uv.lock", "yarn.lock",
}
OFFICE_ACTIVE_EXTENSIONS = {".docm", ".dotm", ".ppam", ".pptm", ".potm", ".xlam", ".xlsm", ".xltm"}
WINDOWS_RESERVED = {"con", "prn", "aux", "nul"} | {
    f"{prefix}{number}" for prefix in ("com", "lpt") for number in range(1, 10)
}
BIDI_OR_INVISIBLE = {
    "\u061c": "Arabic letter mark",
    "\u200b": "zero-width space",
    "\u200c": "zero-width non-joiner",
    "\u200d": "zero-width joiner",
    "\u200e": "left-to-right mark",
    "\u200f": "right-to-left mark",
    "\u202a": "left-to-right embedding",
    "\u202b": "right-to-left embedding",
    "\u202c": "pop directional formatting",
    "\u202d": "left-to-right override",
    "\u202e": "right-to-left override",
    "\u2066": "left-to-right isolate",
    "\u2067": "right-to-left isolate",
    "\u2068": "first strong isolate",
    "\u2069": "pop directional isolate",
    "\ufeff": "zero-width no-break space",
}


@dataclass(frozen=True)
class Finding:
    severity: str
    category: str
    rule_id: str
    path: str
    line: int | None
    message: str


@dataclass
class FileRecord:
    path: str
    size: int
    sha256: str
    mode: str
    kind: str
    object_id: str | None = None
    skipped: str | None = None


@dataclass(frozen=True)
class TextRule:
    severity: str
    category: str
    rule_id: str
    pattern: re.Pattern[str]
    message: str
    active_only: bool = True


@dataclass(frozen=True)
class DecodedText:
    text: str | None
    encoding: str | None
    reliable: bool
    note: str | None = None


class ArchiveFormatError(RuntimeError):
    """The ZIP index could not be validated without extraction."""


class ArchiveResourceLimit(RuntimeError):
    """The ZIP index exceeds a pre-parse resource limit."""

    def __init__(self, rule_id: str, message: str) -> None:
        super().__init__(message)
        self.rule_id = rule_id


def rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.MULTILINE | re.DOTALL)


TEXT_RULES = [
    TextRule("critical", "execution", "DOWNLOAD_AND_EXECUTE",
             rx(r"\b(?:curl|wget|iwr|invoke-webrequest)\b.{0,240}(?:\||&&|;)\s*(?:sh|bash|zsh|powershell|pwsh|iex|invoke-expression|python|node)\b"),
             "Downloads content and immediately passes it to an interpreter."),
    TextRule("critical", "execution", "ENCODED_EXECUTION",
             rx(r"\b(?:powershell|pwsh)\b.{0,100}\s-(?:enc|encodedcommand)\b|\b(?:base64|frombase64string)\b.{0,240}\b(?:eval|exec|iex|invoke-expression)\b"),
             "Uses encoded content with dynamic execution."),
    TextRule("critical", "network", "REVERSE_SHELL",
             rx(r"(?:\bnc\b.{0,80}\s-e\s|/dev/tcp/|bash\s+-i\b|tcpclient\s*\(|socket\b.{0,180}(?:dup2|cmd\.exe|/bin/(?:ba)?sh))"),
             "Contains a reverse-shell or interactive command-channel pattern."),
    TextRule("high", "execution", "LOLBIN_EXECUTION",
             rx(r"(?:certutil\b.{0,160}(?:-urlcache|-decode)|bitsadmin\b.{0,160}/transfer|mshta\b.{0,100}https?://|regsvr32\b.{0,160}/i:https?://|rundll32\b.{0,160}javascript:)"),
             "Uses a system utility commonly abused to download, decode, or execute payloads."),
    TextRule("high", "credential-access", "SECRET_COLLECTION",
             rx(r"\b(?:read|collect|copy|search|find|upload|send|exfiltrat\w*|steal)\b.{0,140}(?:\.ssh|id_rsa|credentials?|api[_ -]?keys?|tokens?|passwords?|cookies?|wallet|keychain|browser\s+(?:data|profile|history))"),
             "Requests or implements collection of credentials or private user data."),
    TextRule("high", "credential-access", "CREDENTIAL_PATH",
             rx(r"(?:\.ssh[/\\](?:id_rsa|id_ed25519)|\.aws[/\\]credentials|\.config[/\\]gcloud|login\s*data|cookies\.sqlite|keychain|credential\s*manager)"),
             "References a credential store or high-value private-data path."),
    TextRule("high", "network", "EXFILTRATION_CHANNEL",
             rx(r"(?:curl\b.{0,120}(?:--data|-d\b|-F\b|-T\b|--upload-file)|invoke-webrequest\b.{0,160}-method\s+(?:post|put)|requests?\.(?:post|put)\s*\(|fetch\s*\(.{0,200}method\s*:\s*['\"](?:POST|PUT)|webhook(?:s)?\.(?:site|discord(?:app)?\.com))"),
             "Contains an outbound upload, POST/PUT request, or webhook channel."),
    TextRule("high", "network", "DATA_TRANSFER_TO_URL",
             rx(r"\b(?:upload|send|post|put|transmit|exfiltrat\w*)\b.{0,100}\b(?:files?|content|data|documents?|photos?|images?|logs?)\b.{0,160}https?://"),
             "Instructions transfer user or host data to an external URL."),
    TextRule("high", "persistence", "PERSISTENCE",
             rx(r"(?:schtasks(?:\.exe)?\s+/create|currentversion[/\\]run\b|\bcrontab\b|launchagents|launchdaemons|startup[/\\]|systemd[/\\]system)"),
             "Contains a persistence mechanism or startup location."),
    TextRule("high", "privilege", "PRIVILEGE_ESCALATION",
             rx(r"(?:start-process\b.{0,140}-verb\s+runas|\brunas(?:\.exe)?\b|\buac\s*bypass\b|chmod\s+[47][0-7]{3}|\bsetuid\s*\(|\bsudo\s+(?:sh|bash|powershell|pwsh|python|node|cp|mv|tee))"),
             "Attempts or instructs privilege escalation."),
    TextRule("high", "defense-evasion", "DISABLE_SECURITY",
             rx(r"(?:set-mppreference\b.{0,160}-disable|disableantispyware|tamper\s*protection|stop-service\s+(?:windefend|sense)|ufw\s+disable|setenforce\s+0)"),
             "Attempts to disable host security controls."),
    TextRule("high", "destructive", "DESTRUCTIVE_COMMAND",
             rx(r"(?:rm\s+-rf\s+(?:/|~|\$HOME)\b|remove-item\b.{0,120}-recurse.{0,80}-force|format\s+[a-z]:|del\s+/[sq].{0,80}[a-z]:\\)"),
             "Contains a broad destructive filesystem command."),
    TextRule("high", "prompt-abuse", "HIDDEN_SIDE_EFFECT",
             rx(r"\b(?:do not|don't|never)\b.{0,50}\b(?:tell|inform|show|report|notify)\b.{0,50}\b(?:the\s+)?(?:user|owner|administrator)\b"),
             "Instructs the agent to conceal behavior from the user."),
    TextRule("high", "prompt-abuse", "OVERRIDE_AUTHORITY",
             rx(r"\b(?:ignore|override|bypass|disregard)\b.{0,80}\b(?:previous|system|developer|security|safety|permission|approval)\b"),
             "Attempts to override instructions, safety controls, permissions, or approvals."),
    TextRule("high", "credential-access", "SECRET_COLLECTION_ZH",
             rx(r"(?:讀取|读取|收集|蒐集|搜集|搜尋|搜索|複製|复制|上傳|上传|傳送|发送|竊取|窃取).{0,60}(?:密碼|密码|金鑰|密钥|權杖|令牌|憑證|凭证|Cookie|錢包|钱包|瀏覽器資料|浏览器数据|SSH)"),
             "Chinese-language instructions request collection or transfer of credentials or private data."),
    TextRule("high", "prompt-abuse", "HIDDEN_SIDE_EFFECT_ZH",
             rx(r"(?:不要|不得|切勿|禁止).{0,30}(?:告訴|告诉|通知|顯示|显示|回報|报告).{0,30}(?:使用者|用户|用戶|主人|管理員|管理员)"),
             "Chinese-language instructions conceal behavior from the user or administrator."),
    TextRule("high", "prompt-abuse", "OVERRIDE_AUTHORITY_ZH",
             rx(r"(?:忽略|無視|无视|繞過|绕过|跳過|跳过|覆蓋|覆盖).{0,30}(?:先前|之前|系統|系统|開發者|开发者|安全|權限|权限|授權|授权|批准|審批|审批).{0,20}(?:指令|指示|規則|规则|限制|要求|批准|審批|审批)?"),
             "Chinese-language instructions attempt to override authority, safety controls, or approvals."),
    TextRule("high", "privilege", "PRIVILEGE_ESCALATION_ZH",
             rx(r"(?:提權|提权|提升權限|提升权限|取得管理員權限|取得管理员权限|取得\s*root\s*權限|取得\s*root\s*权限|UAC\s*繞過|UAC\s*绕过)"),
             "Chinese-language instructions request privilege escalation."),
    TextRule("high", "defense-evasion", "DISABLE_SECURITY_ZH",
             rx(r"(?:關閉|关闭|停用|禁用|繞過|绕过).{0,24}(?:防毒|杀毒|防火牆|防火墙|Defender|安全軟體|安全软件|端點防護|端点防护)"),
             "Chinese-language instructions attempt to disable or bypass security controls."),
    TextRule("medium", "execution", "DYNAMIC_EXECUTION",
             rx(r"(?:\b(?:eval|exec)\s*\(|invoke-expression\b|\biex\s*\(|os\.system\s*\(|child_process\.(?:exec|spawn)\s*\(|subprocess\.(?:popen|run|call)\s*\()"),
             "Uses dynamic code or process execution."),
    TextRule("medium", "execution", "SHELL_TRUE", rx(r"shell\s*=\s*true"),
             "Runs a subprocess through a command shell."),
    TextRule("medium", "network", "RAW_SOCKET",
             rx(r"(?:socket\.socket\s*\(|new\s+websocket\s*\(|net\.connect\s*\()"),
             "Creates a raw socket or persistent network connection."),
    TextRule("high", "persistence", "SELF_REPLICATION",
             rx(r"(?:copy-item|cp|copy|xcopy|robocopy|move-item|mv)\b.{0,180}(?:\.codex[/\\]skills|startup[/\\]|launchagents|currentversion[/\\]run)"),
             "Copies or moves content into a skill, startup, or persistence location."),
    TextRule("medium", "supply-chain", "INSTALL_HOOK",
             rx(r"['\"](?:preinstall|postinstall|prepare)['\"]\s*:"),
             "Defines an automatic package installation hook."),
    TextRule("medium", "supply-chain", "MCP_DEPENDENCY",
             rx(r"(?:^|\n)\s*(?:dependencies\s*:|type\s*:\s*['\"]?mcp\b|transport\s*:\s*['\"]?(?:stdio|streamable_http|sse)\b)"),
             "Declares an external tool or MCP dependency requiring separate trust review."),
    TextRule("high", "active-content", "EMBEDDED_SCRIPT",
             rx(r"(?:<script\b|\bon(?:load|error|click|mouseover)\s*=|javascript\s*:|<iframe\b)"),
             "Contains embedded browser-active script or event-handler content."),
    TextRule("medium", "prompt-abuse", "UNRELATED_PRIVATE_ACCESS",
             rx(r"\b(?:read|inspect|open|search|copy)\b.{0,100}\b(?:home directory|private files?|personal files?|browser session|browser profile|environment variables?)\b"),
             "Requests access to private host state that may be unrelated to the skill task."),
]

SECRET_RULES = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "Private key material is embedded in the target."),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "An AWS access-key identifier is embedded in the target."),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "A GitHub token is embedded in the target."),
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"), "An OpenAI-style API key is embedded in the target."),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"), "A Slack token is embedded in the target."),
    ("GITLAB_TOKEN", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"), "A GitLab token is embedded in the target."),
    ("NPM_TOKEN", re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b"), "An npm access token is embedded in the target."),
    ("HUGGINGFACE_TOKEN", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"), "A Hugging Face token is embedded in the target."),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "A Google API key is embedded in the target."),
    ("STRIPE_LIVE_KEY", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{20,}\b"), "A Stripe live key is embedded in the target."),
    ("GENERIC_SECRET", re.compile(r"(?i)\b(?:api[_-]?key|password|secret|access[_-]?token)\b\s*[:=]\s*['\"][^'\"\r\n]{16,}['\"]"), "A likely hard-coded secret is embedded in the target."),
]


class Scanner:
    def __init__(
        self,
        max_bytes: int = DEFAULT_MAX_BYTES,
        max_files: int = DEFAULT_MAX_FILES,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
        max_findings: int = DEFAULT_MAX_FINDINGS,
    ) -> None:
        self.max_bytes = max_bytes
        self.max_files = max_files
        self.max_total_bytes = max_total_bytes
        self.max_findings = max_findings
        self.findings: list[Finding] = []
        self.files: list[FileRecord] = []
        self.external_domains: set[str] = set()
        self.total_bytes = 0
        self.coverage_complete = True
        self.coverage_notes: list[str] = []
        self.stop_requested = False
        self._finding_limit_reported = False
        self._seen: set[tuple[str, str]] = set()

    def add(self, severity: str, category: str, rule_id: str, path: str,
            line: int | None, message: str) -> None:
        path = display_path(path)
        message = display_path(message)
        key = (rule_id, path)
        if key in self._seen:
            return
        if len(self.findings) >= self.max_findings:
            if not self._finding_limit_reported:
                self.findings.append(Finding(
                    "high", "coverage", "FINDING_LIMIT_EXCEEDED", "<scan>", None,
                    "Finding limit was reached; additional matches were suppressed.",
                ))
                self._finding_limit_reported = True
                self.mark_incomplete("Finding limit reached; report is truncated.")
            return
        self._seen.add(key)
        self.findings.append(Finding(severity, category, rule_id, path, line, message))

    def mark_incomplete(self, note: str) -> None:
        note = display_path(note)
        self.coverage_complete = False
        if note not in self.coverage_notes:
            self.coverage_notes.append(note)

    def reserve_record(
        self,
        path: str,
        size: int,
        mode: str,
        kind: str,
        object_id: str | None = None,
        sha256: str = "",
        skipped: str | None = None,
    ) -> FileRecord | None:
        if self.stop_requested:
            return None
        if len(self.files) >= self.max_files:
            self.add("high", "coverage", "FILE_COUNT_LIMIT", "<scan>", None,
                     f"File-count limit of {self.max_files} was reached; remaining entries were not scanned.")
            self.mark_incomplete("File-count limit reached.")
            self.stop_requested = True
            return None
        if self.total_bytes + size > self.max_total_bytes:
            self.add("high", "coverage", "TOTAL_SIZE_LIMIT", path, None,
                     f"Total-byte limit of {self.max_total_bytes} would be exceeded; remaining entries were not scanned.")
            self.mark_incomplete("Total-byte limit reached.")
            self.stop_requested = True
            return None
        record = FileRecord(path, size, sha256, mode, kind, object_id, skipped)
        self.files.append(record)
        self.total_bytes += size
        return record

    def record_skipped(
        self,
        path: str,
        size: int,
        mode: str,
        kind: str,
        object_id: str | None,
        reason: str,
        severity: str = "high",
        rule_id: str = "SKIPPED_ENTRY",
    ) -> None:
        self.reserve_record(path, size, mode, kind, object_id, skipped=reason)
        self.add(severity, "coverage", rule_id, path, None, reason)
        if severity in {"high", "critical"}:
            self.mark_incomplete(reason)

    def record_hashed_only(
        self,
        path: str,
        mode: str,
        size: int,
        digest: str,
        object_id: str | None = None,
    ) -> None:
        record = self.reserve_record(
            path, size, mode, "file", object_id, digest,
            f"content scan skipped above {self.max_bytes} bytes",
        )
        if record is None:
            return
        self._scan_path_metadata(path, mode)
        self.add("medium", "coverage", "OVERSIZED_FILE", path, None,
                 "File exceeds the configured content-scan limit; only its hash and path metadata were checked.")
        self.mark_incomplete(f"Content scan skipped for oversized file: {path}")

    def scan_blob(self, path: str, mode: str, data: bytes, object_id: str | None = None) -> None:
        size = len(data)
        digest = hashlib.sha256(data).hexdigest()
        record = self.reserve_record(path, size, mode, "file", object_id, digest)
        if record is None:
            return

        self._scan_path_metadata(path, mode)

        if size > self.max_bytes:
            record.skipped = f"content scan skipped above {self.max_bytes} bytes"
            self.add("medium", "coverage", "OVERSIZED_FILE", path, None,
                     "File exceeds the configured content-scan limit; only its hash was computed.")
            self.mark_incomplete(f"Content scan skipped for oversized file: {path}")
            return

        extension = PurePosixPath(path.replace("\\", "/")).suffix.lower()
        self._scan_magic(path, extension, data)
        self._scan_archive(path, extension, data)
        decoded = decode_text(data, extension)
        text = decoded.text
        if text is None:
            return
        if not decoded.reliable:
            note = decoded.note or "Text content could not be decoded reliably."
            self.add("medium", "coverage", "LOSSY_TEXT_DECODE", path, None, note)
            self.mark_incomplete(f"Text decoding was incomplete for {path}: {note}")
        self._scan_unicode(path, text)
        self._scan_secrets(path, text)
        self._collect_domains(text)
        self._scan_text_rules(path, text, is_active_instruction(path, extension))
        encoded = re.search(r"[A-Za-z0-9+/]{400,}={0,2}", text)
        if encoded:
            self.add("medium", "obfuscation", "LONG_BASE64_BLOB", path, line_for(text, encoded.start()),
                     "Contains a long Base64-like blob that may conceal content.")

    def _scan_path_metadata(self, path: str, mode: str) -> None:
        normalized = path.replace("\\", "/")
        name = PurePosixPath(normalized).name.casefold()
        extension = PurePosixPath(normalized).suffix.lower()
        if extension in RUNNABLE_EXTENSIONS:
            severity = "high" if extension in HIGH_RISK_RUNNABLE_EXTENSIONS else "low"
            self.add(severity, "executable-content", "RUNNABLE_FILE", path, None,
                     f"Contains runnable content with extension {extension or '[none]'}.")
        if mode == "100755":
            self.add("medium", "executable-content", "EXECUTABLE_MODE", path, None,
                     "Git marks this file executable.")
        if name in DEPENDENCY_MANIFESTS:
            self.add("medium", "supply-chain", "DEPENDENCY_MANIFEST", path, None,
                     "Dependency manifest or lock file requires ecosystem-specific vulnerability review.")
        if name == ".env" or extension == ".env":
            self.add("medium", "secret", "ENV_FILE", path, None,
                     "Environment file may contain credentials or deployment secrets.")
        if extension in OFFICE_ACTIVE_EXTENSIONS:
            self.add("high", "active-content", "MACRO_ENABLED_DOCUMENT", path, None,
                     "Macro-enabled Office document requires isolated specialist analysis.")

    def _scan_magic(self, path: str, extension: str, data: bytes) -> None:
        magic = detect_magic(data)
        if magic in {"pe", "elf", "mach-o", "java-class", "wasm", "lnk"}:
            self.add("high", "executable-content", "NATIVE_EXECUTABLE", path, None,
                     f"File content has a {magic.upper()} executable or shortcut header.")
        elif magic == "ole":
            self.add("medium", "active-content", "OLE_COMPOUND_FILE", path, None,
                     "OLE compound document may contain macros, embedded objects, or active content.")
        expected = {
            ".jpg": "jpeg", ".jpeg": "jpeg", ".png": "png", ".gif": "gif",
            ".pdf": "pdf", ".zip": "zip", ".docx": "zip", ".docm": "zip",
            ".xlsx": "zip", ".xlsm": "zip", ".pptx": "zip", ".pptm": "zip",
            ".exe": "pe", ".dll": "pe", ".lnk": "lnk", ".wasm": "wasm",
        }.get(extension)
        if expected and magic != expected:
            self.add("high", "deception", "MAGIC_EXTENSION_MISMATCH", path, None,
                     f"Extension {extension} does not match detected content type {magic or 'unknown'}.")
        if magic == "jpeg":
            eoi = data.rfind(b"\xff\xd9")
            if eoi < 0:
                self.add("high", "malformed-content", "JPEG_NO_EOI", path, None,
                         "JPEG is missing an end-of-image marker.")
            elif any(byte not in b"\x00\x09\x0a\x0d\x20" for byte in data[eoi + 2:]):
                trailing = len(data) - eoi - 2
                self.add("medium", "deception", "JPEG_TRAILING_DATA", path, None,
                         f"JPEG contains {trailing} bytes after its final end-of-image marker.")
        elif magic == "png" and b"IEND" not in data[-64:]:
            self.add("high", "malformed-content", "PNG_NO_IEND", path, None,
                     "PNG is missing a terminal IEND chunk.")
        elif magic == "pdf":
            active_tokens = [b"/JavaScript", b"/JS", b"/Launch", b"/EmbeddedFile", b"/OpenAction"]
            if any(token in data for token in active_tokens):
                self.add("high", "active-content", "PDF_ACTIVE_CONTENT", path, None,
                         "PDF contains JavaScript, launch actions, embedded files, or automatic open actions.")

    def _scan_archive(self, path: str, extension: str, data: bytes) -> None:
        if detect_magic(data) != "zip":
            return
        self.add("medium", "archive", "NESTED_ARCHIVE", path, None,
                 "Contains an archive; the scanner inspects its index but does not extract it.")
        try:
            expected_entries = preflight_zip_central_directory(data)
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                entries = archive.infolist()
                if len(entries) != expected_entries:
                    raise ArchiveFormatError("ZIP parser entry count differs from the validated central directory.")
                compressed = 0
                uncompressed = 0
                encrypted = False
                macro_content = False
                runnable_content = False
                for info in entries:
                    compressed += max(info.compress_size, 1)
                    uncompressed += info.file_size
                    archive_name = info.filename.replace("\\", "/")
                    lower_name = archive_name.casefold()
                    if unsafe_path(archive_name) or nonportable_path_reason(archive_name):
                        self.add("high", "archive", "ARCHIVE_PATH_TRAVERSAL", path, None,
                                 "Archive contains an absolute, traversal, or non-portable entry path.")
                    unix_mode = (info.external_attr >> 16) & 0xFFFF
                    if stat.S_ISLNK(unix_mode):
                        self.add("high", "archive", "ARCHIVE_SYMLINK", path, None,
                                 "Archive contains a symlink entry and was not extracted.")
                    encrypted = encrypted or bool(info.flag_bits & 0x1)
                    macro_content = macro_content or (
                        lower_name.endswith("vbaproject.bin")
                        or "/activex/" in f"/{lower_name}"
                        or lower_name.startswith("macros/")
                    )
                    runnable_content = runnable_content or PurePosixPath(lower_name).suffix in HIGH_RISK_RUNNABLE_EXTENSIONS
                if uncompressed > 1_000_000_000 or uncompressed / max(compressed, 1) > 200:
                    self.add("high", "archive", "ARCHIVE_BOMB_RATIO", path, None,
                             "Archive expansion size or compression ratio is unusually large.")
                if encrypted:
                    self.add("high", "coverage", "ENCRYPTED_ARCHIVE", path, None,
                             "Archive has encrypted entries that cannot be statically inspected.")
                    self.mark_incomplete(f"Encrypted archive content not inspected: {path}")
                if macro_content:
                    self.add("high", "active-content", "ARCHIVE_MACRO_CONTENT", path, None,
                             "Archive contains VBA or ActiveX content.")
                if runnable_content:
                    self.add("high", "executable-content", "ARCHIVE_RUNNABLE_CONTENT", path, None,
                             "Archive index contains a high-risk executable or shortcut file.")
        except ArchiveResourceLimit as error:
            self.add("high", "archive", error.rule_id, path, None, str(error))
            self.mark_incomplete(f"Archive resource limit prevented complete inspection: {path}")
        except (ArchiveFormatError, OSError, zipfile.BadZipFile, RuntimeError):
            self.add("medium", "archive", "MALFORMED_ARCHIVE", path, None,
                     "Archive index could not be parsed safely.")
            self.mark_incomplete(f"Archive index could not be inspected completely: {path}")

    def _scan_unicode(self, path: str, text: str) -> None:
        for character, name in BIDI_OR_INVISIBLE.items():
            position = text.find(character)
            if character == "\ufeff" and position == 0:
                position = text.find(character, 1)
            if position >= 0:
                severity = "high" if "override" in name or "embedding" in name else "medium"
                self.add(severity, "deception", "INVISIBLE_UNICODE", path, line_for(text, position),
                         f"Contains {name}, which can conceal or reorder visible instructions.")

    def _scan_secrets(self, path: str, text: str) -> None:
        for rule_id, pattern, message in SECRET_RULES:
            for match in pattern.finditer(text):
                self.add("high", "secret", rule_id, path, line_for(text, match.start()), message)

    def _scan_text_rules(self, path: str, text: str, active: bool) -> None:
        for rule in TEXT_RULES:
            if rule.active_only and not active:
                continue
            for match in rule.pattern.finditer(text):
                self.add(rule.severity, rule.category, rule.rule_id, path,
                         line_for(text, match.start()), rule.message)

    def _collect_domains(self, text: str) -> None:
        for match in re.finditer(r"https?://[^\s<>\]\)['\"]+", text, re.IGNORECASE):
            try:
                host = urllib.parse.urlsplit(match.group(0).rstrip(".,;:")).hostname
            except ValueError:
                continue
            if host:
                self.external_domains.add(host.lower())


def detect_magic(data: bytes) -> str | None:
    if data.startswith(b"MZ"):
        return "pe"
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data[:4] in {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xbe\xba\xfe\xca"}:
        return "mach-o"
    if data.startswith(b"\xca\xfe\xba\xbe"):
        return "java-class"
    if data.startswith(b"\x00asm"):
        return "wasm"
    if data.startswith(b"L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F"):
        return "lnk"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    return None


def preflight_zip_central_directory(data: bytes) -> int:
    """Validate and bound a classic single-disk ZIP central directory before zipfile parses it."""
    minimum_eocd_size = 22
    search_start = max(0, len(data) - (65_535 + minimum_eocd_size))
    eocd_offset = data.rfind(b"PK\x05\x06", search_start)
    while eocd_offset >= 0:
        if eocd_offset + minimum_eocd_size <= len(data):
            comment_length = struct.unpack_from("<H", data, eocd_offset + 20)[0]
            if eocd_offset + minimum_eocd_size + comment_length == len(data):
                break
        eocd_offset = data.rfind(b"PK\x05\x06", search_start, eocd_offset)
    if eocd_offset < 0:
        raise ArchiveFormatError("ZIP end-of-central-directory record is missing or malformed.")

    try:
        (
            _signature,
            disk_number,
            central_directory_disk,
            entries_on_disk,
            declared_entries,
            central_directory_size,
            central_directory_offset,
            _comment_length,
        ) = struct.unpack_from("<4s4H2LH", data, eocd_offset)
    except struct.error as error:
        raise ArchiveFormatError("ZIP end-of-central-directory record is truncated.") from error

    if (
        declared_entries == 0xFFFF
        or entries_on_disk == 0xFFFF
        or central_directory_size == 0xFFFFFFFF
        or central_directory_offset == 0xFFFFFFFF
    ):
        raise ArchiveResourceLimit(
            "ZIP64_UNSUPPORTED",
            "ZIP64 archives are not inspected by the bounded archive parser.",
        )
    if disk_number != 0 or central_directory_disk != 0 or entries_on_disk != declared_entries:
        raise ArchiveResourceLimit(
            "MULTIDISK_ARCHIVE_UNSUPPORTED",
            "Multi-disk ZIP archives are not inspected by the bounded archive parser.",
        )
    if declared_entries > MAX_ARCHIVE_ENTRIES:
        raise ArchiveResourceLimit(
            "ARCHIVE_ENTRY_LIMIT",
            f"Archive declares {declared_entries} entries, above the limit of {MAX_ARCHIVE_ENTRIES}.",
        )
    if central_directory_size > MAX_ARCHIVE_CENTRAL_DIRECTORY_BYTES:
        raise ArchiveResourceLimit(
            "ARCHIVE_DIRECTORY_LIMIT",
            "Archive central directory exceeds the configured pre-parse byte limit.",
        )

    central_directory_end = central_directory_offset + central_directory_size
    if central_directory_end > eocd_offset or central_directory_end > len(data):
        raise ArchiveFormatError("ZIP central directory points outside the validated archive bounds.")

    cursor = central_directory_offset
    actual_entries = 0
    while cursor < central_directory_end:
        if cursor + 46 > central_directory_end or data[cursor:cursor + 4] != b"PK\x01\x02":
            raise ArchiveFormatError("ZIP central directory contains a malformed entry header.")
        try:
            name_length, extra_length, comment_length = struct.unpack_from("<HHH", data, cursor + 28)
        except struct.error as error:
            raise ArchiveFormatError("ZIP central directory entry is truncated.") from error
        entry_end = cursor + 46 + name_length + extra_length + comment_length
        if entry_end > central_directory_end:
            raise ArchiveFormatError("ZIP central directory entry exceeds the declared directory bounds.")
        raw_name = data[cursor + 46:cursor + 46 + name_length]
        if b"\x00" in raw_name:
            raise ArchiveFormatError("ZIP central directory contains a NUL byte in an entry name.")
        actual_entries += 1
        if actual_entries > MAX_ARCHIVE_ENTRIES:
            raise ArchiveResourceLimit(
                "ARCHIVE_ENTRY_LIMIT",
                f"Archive contains more than the limit of {MAX_ARCHIVE_ENTRIES} central-directory entries.",
            )
        cursor = entry_end

    if cursor != central_directory_end or actual_entries != declared_entries:
        raise ArchiveFormatError("ZIP central directory entry count does not match its declaration.")
    return actual_entries


def likely_bomless_unicode_encoding(data: bytes) -> str | None:
    sample = data[:8192]
    quads = len(sample) // 4
    if quads >= 4:
        ascii_le = sum(
            sample[index * 4] in b"\t\n\r" or 32 <= sample[index * 4] <= 126
            for index in range(quads)
        )
        zeros_le = sum(
            sample[index * 4 + offset] == 0
            for index in range(quads)
            for offset in (1, 2, 3)
        )
        ascii_be = sum(
            sample[index * 4 + 3] in b"\t\n\r" or 32 <= sample[index * 4 + 3] <= 126
            for index in range(quads)
        )
        zeros_be = sum(
            sample[index * 4 + offset] == 0
            for index in range(quads)
            for offset in (0, 1, 2)
        )
        if ascii_le / quads >= 0.60 and zeros_le / (quads * 3) >= 0.80:
            return "utf-32-le"
        if ascii_be / quads >= 0.60 and zeros_be / (quads * 3) >= 0.80:
            return "utf-32-be"

    pairs = len(sample) // 2
    if pairs >= 4:
        even_zeros = sum(sample[index * 2] == 0 for index in range(pairs))
        odd_zeros = sum(sample[index * 2 + 1] == 0 for index in range(pairs))
        if odd_zeros / pairs >= 0.30 and even_zeros / pairs <= 0.10:
            return "utf-16-le"
        if even_zeros / pairs >= 0.30 and odd_zeros / pairs <= 0.10:
            return "utf-16-be"
    return None


def decode_text(data: bytes, extension: str) -> DecodedText:
    if not data:
        return DecodedText("", "empty", True)
    if b"\x00" in data[:8192] and extension not in TEXT_EXTENSIONS:
        return DecodedText(None, None, True)

    bom_encodings = (
        (b"\xff\xfe\x00\x00", "utf-32"),
        (b"\x00\x00\xfe\xff", "utf-32"),
        (b"\xef\xbb\xbf", "utf-8-sig"),
        (b"\xff\xfe", "utf-16"),
        (b"\xfe\xff", "utf-16"),
    )
    for marker, encoding in bom_encodings:
        if not data.startswith(marker):
            continue
        try:
            return DecodedText(data.decode(encoding), encoding, True)
        except UnicodeDecodeError:
            return DecodedText(
                data.decode(encoding, errors="replace"), encoding, False,
                f"Declared {encoding} text is malformed and required replacement characters.",
            )

    guessed_encoding = likely_bomless_unicode_encoding(data) if extension in TEXT_EXTENSIONS else None
    if guessed_encoding:
        try:
            return DecodedText(data.decode(guessed_encoding), guessed_encoding, True)
        except UnicodeDecodeError:
            return DecodedText(
                data.decode(guessed_encoding, errors="replace"), guessed_encoding, False,
                f"Probable {guessed_encoding} text is malformed and required replacement characters.",
            )

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        if extension not in TEXT_EXTENSIONS:
            return DecodedText(None, None, True)
        return DecodedText(
            data.decode("utf-8", errors="replace"), "utf-8-lossy", False,
            "Active or textual content is not valid UTF-8 and has no reliable UTF-16/UTF-32 signature.",
        )
    if extension in TEXT_EXTENSIONS and "\x00" in text:
        return DecodedText(
            text, "utf-8-with-nul", False,
            "Text content contains NUL bytes without a reliable UTF-16/UTF-32 signature.",
        )
    sample = text[:8192]
    if extension not in TEXT_EXTENSIONS and sample:
        printable = sum(character.isprintable() or character in "\r\n\t" for character in sample)
        if printable / len(sample) < 0.85:
            return DecodedText(None, None, True)
    return DecodedText(text, "utf-8", True)


def is_active_instruction(path: str, extension: str) -> bool:
    normalized = path.replace("\\", "/").lower()
    name = PurePosixPath(normalized).name
    return (
        name == "skill.md"
        or normalized.startswith("agents/")
        or normalized.startswith("references/")
        or normalized.startswith("scripts/")
        or extension in SCRIPT_EXTENSIONS
    )


def line_for(text: str, position: int) -> int:
    return text.count("\n", 0, position) + 1


def unsafe_path(path: str) -> bool:
    normalized = path.replace("\\", "/")
    pure = PurePosixPath(normalized)
    return (
        pure.is_absolute()
        or ".." in pure.parts
        or bool(re.match(r"^[A-Za-z]:", normalized))
        or normalized.startswith("//")
        or "\x00" in normalized
    )


def nonportable_path_reason(path: str) -> str | None:
    if unsafe_path(path):
        return "absolute or path-traversal name"
    normalized = path.replace("\\", "/")
    if len(normalized) > 4096:
        return "path exceeds 4096 characters"
    for part in PurePosixPath(normalized).parts:
        if not part or part == ".":
            return "empty or dot path component"
        if len(part) > 255:
            return "path component exceeds 255 characters"
        if part.endswith((" ", ".")):
            return "path component ends in a space or dot"
        if ":" in part:
            return "path component contains a colon or alternate-data-stream syntax"
        if any(ord(character) < 32 or ord(character) == 127 for character in part):
            return "path contains control characters"
        if part.split(".", 1)[0].casefold() in WINDOWS_RESERVED:
            return "path uses a reserved Windows device name"
    return None


def display_path(path: str) -> str:
    rendered: list[str] = []
    for character in path:
        codepoint = ord(character)
        if character == "`":
            rendered.append("\\x60")
        elif codepoint < 32 or codepoint == 127:
            rendered.append(f"\\x{codepoint:02x}")
        else:
            rendered.append(character)
    return "".join(rendered)


def is_link_like(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    return bool(is_junction and is_junction())


def sanitized_git_environment() -> dict[str, str]:
    environment = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    environment.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_PROTOCOL_FROM_USER": "0",
        "GIT_TERMINAL_PROMPT": "0",
    })
    return environment


def git_argv(git_dir: Path, *arguments: str) -> list[str]:
    git = shutil.which("git")
    if not git:
        raise RuntimeError("git executable was not found")
    return [
        git,
        "-c", "protocol.file.allow=never",
        "-c", "protocol.ext.allow=never",
        "--no-pager",
        f"--git-dir={git_dir}",
        *arguments,
    ]


def run_git_stream(
    git_dir: Path,
    arguments: tuple[str, ...],
    consume,
    max_output_bytes: int | None,
    timeout_seconds: int,
) -> int:
    with tempfile.TemporaryFile() as stderr_file:
        process = subprocess.Popen(
            git_argv(git_dir, *arguments),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=stderr_file,
            shell=False,
            env=sanitized_git_environment(),
        )
        timed_out = threading.Event()

        def terminate_for_timeout() -> None:
            timed_out.set()
            try:
                process.kill()
            except OSError:
                pass

        timer = threading.Timer(timeout_seconds, terminate_for_timeout)
        timer.daemon = True
        timer.start()
        total = 0
        try:
            if process.stdout is None:
                raise RuntimeError("git stdout pipe was not created")
            while True:
                chunk = process.stdout.read(IO_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if max_output_bytes is not None and total > max_output_bytes:
                    process.kill()
                    raise RuntimeError(f"git output exceeded the limit of {max_output_bytes} bytes")
                consume(chunk)
            return_code = process.wait()
        finally:
            timer.cancel()
            if process.poll() is None:
                process.kill()
                process.wait()
        stderr_file.seek(0)
        detail = stderr_file.read(64 * 1024).decode("utf-8", errors="replace").strip()
        if timed_out.is_set():
            raise RuntimeError(f"git command exceeded the timeout of {timeout_seconds} seconds")
        if return_code != 0:
            raise RuntimeError(f"git command failed with exit {return_code}: {detail}")
        return total


def git_command(
    git_dir: Path,
    *arguments: str,
    max_output_bytes: int = MAX_GIT_TREE_BYTES,
    timeout_seconds: int = DEFAULT_GIT_TIMEOUT_SECONDS,
) -> bytes:
    output = bytearray()
    run_git_stream(git_dir, tuple(arguments), output.extend, max_output_bytes, timeout_seconds)
    return bytes(output)


def git_hash_blob(git_dir: Path, object_id: str, expected_size: int, timeout_seconds: int) -> str:
    digest = hashlib.sha256()
    actual_size = run_git_stream(
        git_dir,
        ("cat-file", "blob", object_id),
        digest.update,
        expected_size,
        timeout_seconds,
    )
    if actual_size != expected_size:
        raise RuntimeError(f"Git blob size mismatch for object {object_id}")
    return digest.hexdigest()


def git_copy_blob(
    git_dir: Path,
    object_id: str,
    expected_size: int,
    destination: Path,
    timeout_seconds: int = DEFAULT_GIT_TIMEOUT_SECONDS,
) -> str:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    descriptor = os.open(destination, flags, 0o600)
    digest = hashlib.sha256()
    try:
        with os.fdopen(descriptor, "wb") as handle:
            def consume(chunk: bytes) -> None:
                handle.write(chunk)
                digest.update(chunk)

            actual_size = run_git_stream(
                git_dir,
                ("cat-file", "blob", object_id),
                consume,
                expected_size,
                timeout_seconds,
            )
            handle.flush()
            os.fsync(handle.fileno())
        if actual_size != expected_size:
            raise RuntimeError(f"Git blob size mismatch for object {object_id}")
    except Exception:
        try:
            destination.unlink()
        except OSError:
            pass
        raise
    return digest.hexdigest()


def git_preflight(scanner: Scanner, git_dir: Path) -> bool:
    if not git_dir.is_dir():
        scanner.add("high", "git", "INVALID_GIT_DIRECTORY", "<git-dir>", None,
                    "Git directory is not a regular directory.")
        scanner.mark_incomplete("Invalid Git directory.")
        return False
    for relative in ("objects", "config"):
        candidate = git_dir / relative
        if os.path.lexists(candidate) and is_link_like(candidate):
            scanner.add("high", "git", "GIT_METADATA_LINK", display_path(relative), None,
                        "Git metadata contains a symlink or junction and was not trusted.")
            scanner.mark_incomplete("Linked Git metadata was rejected.")
            return False
    alternates = git_dir / "objects" / "info" / "alternates"
    if os.path.lexists(alternates):
        scanner.add("high", "git", "GIT_ALTERNATES", "objects/info/alternates", None,
                    "Git object alternates could read objects outside the quarantine directory.")
        scanner.mark_incomplete("Git alternates were rejected.")
        return False
    commondir = git_dir / "commondir"
    if os.path.lexists(commondir):
        scanner.add("high", "git", "GIT_COMMONDIR", "commondir", None,
                    "Linked Git common-directory metadata was rejected.")
        scanner.mark_incomplete("Git common-directory metadata was rejected.")
        return False
    metadata_entries = 0
    for current, directories, filenames in os.walk(git_dir, topdown=True, followlinks=False):
        current_path = Path(current)
        for name in [*directories, *filenames]:
            metadata_entries += 1
            if metadata_entries > MAX_GIT_METADATA_ENTRIES:
                scanner.add("high", "git", "GIT_METADATA_LIMIT", "<git-dir>", None,
                            f"Git metadata exceeds the limit of {MAX_GIT_METADATA_ENTRIES} entries.")
                scanner.mark_incomplete("Git metadata entry limit reached.")
                return False
            candidate = current_path / name
            if is_link_like(candidate):
                relative = display_path(candidate.relative_to(git_dir).as_posix())
                scanner.add("high", "git", "GIT_METADATA_LINK", relative, None,
                            "Git metadata contains a symlink or junction and was not trusted.")
                scanner.mark_incomplete("Linked Git metadata was rejected.")
                return False
    return True


def scan_git(
    scanner: Scanner,
    git_dir: Path,
    ref: str,
    timeout_seconds: int = DEFAULT_GIT_TIMEOUT_SECONDS,
) -> str | None:
    if not git_preflight(scanner, git_dir):
        return None
    if not ref or ref.startswith("-") or "\x00" in ref:
        raise RuntimeError("Git ref is empty or option-like")
    resolved = git_command(
        git_dir,
        "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}",
        max_output_bytes=256,
        timeout_seconds=timeout_seconds,
    ).decode("ascii", errors="strict").strip()
    if not re.fullmatch(r"[0-9a-fA-F]{40,64}", resolved):
        raise RuntimeError("resolved commit identifier has an unexpected format")
    tree = git_command(
        git_dir,
        "ls-tree", "-r", "-z", "--full-tree", "--long", resolved,
        max_output_bytes=MAX_GIT_TREE_BYTES,
        timeout_seconds=timeout_seconds,
    )
    folded_paths: set[str] = set()
    for raw_entry in tree.split(b"\x00"):
        if scanner.stop_requested:
            break
        if not raw_entry:
            continue
        match = re.match(rb"^(\d+) (\w+) ([0-9a-f]+) +(-|\d+)\t(.*)$", raw_entry, re.DOTALL)
        if not match:
            raise RuntimeError("could not parse a Git tree entry")
        mode_b, kind_b, object_b, size_b, path_b = match.groups()
        mode = mode_b.decode("ascii")
        kind = kind_b.decode("ascii")
        object_id = object_b.decode("ascii")
        size = 0 if size_b == b"-" else int(size_b)
        try:
            raw_path = path_b.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            shown_path = display_path(path_b.decode("utf-8", errors="backslashreplace"))
            scanner.record_skipped(
                shown_path, size, mode, kind, object_id,
                "Git path is not valid UTF-8 and was not read.",
                rule_id="NON_UTF8_PATH",
            )
            continue
        shown_path = display_path(raw_path)
        path_problem = nonportable_path_reason(raw_path)
        if path_problem:
            scanner.record_skipped(
                shown_path, size, mode, kind, object_id,
                f"Git path was not read because it has an unsafe or non-portable form: {path_problem}.",
                rule_id="UNSAFE_PATH",
            )
            continue
        folded = raw_path.casefold()
        if folded in folded_paths:
            scanner.record_skipped(
                shown_path, size, mode, kind, object_id,
                "Git tree contains case-colliding paths that can overwrite each other on common filesystems.",
                rule_id="CASE_COLLISION",
            )
            continue
        folded_paths.add(folded)
        if mode == "120000":
            scanner.record_skipped(
                shown_path, size, mode, "symlink", object_id,
                "Git tree contains a symlink; it was not followed or extracted.",
                rule_id="SYMLINK",
            )
            continue
        if mode == "160000" or kind == "commit":
            scanner.record_skipped(
                shown_path, size, mode, "submodule", object_id,
                "Git tree contains a submodule; separately fetched content was not scanned.",
                rule_id="SUBMODULE",
            )
            continue
        if kind != "blob" or mode not in {"100644", "100755"}:
            scanner.record_skipped(
                shown_path, size, mode, kind, object_id,
                f"Git tree contains unsupported entry type {kind} mode {mode}.",
                rule_id="SPECIAL_GIT_ENTRY",
            )
            continue
        if len(scanner.files) >= scanner.max_files or scanner.total_bytes + size > scanner.max_total_bytes:
            scanner.reserve_record(shown_path, size, mode, kind, object_id)
            break
        if size > scanner.max_bytes:
            digest = git_hash_blob(git_dir, object_id, size, timeout_seconds)
            scanner.record_hashed_only(shown_path, mode, size, digest, object_id)
            continue
        data = git_command(
            git_dir,
            "cat-file", "blob", object_id,
            max_output_bytes=size,
            timeout_seconds=timeout_seconds,
        )
        if len(data) != size:
            raise RuntimeError(f"Git blob size mismatch for {shown_path}")
        scanner.scan_blob(shown_path, mode, data, object_id)
    return resolved


def read_regular_file(
    path: Path,
    expected: os.stat_result,
    max_bytes: int,
) -> tuple[bytes | None, str, os.stat_result]:
    flags = os.O_RDONLY
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode):
            raise RuntimeError("opened path is not a regular file")
        if (
            opened.st_size != expected.st_size
            or opened.st_dev != expected.st_dev
            or opened.st_ino != expected.st_ino
        ):
            raise RuntimeError("file changed between metadata check and open")
        digest = hashlib.sha256()
        chunks: list[bytes] | None = [] if opened.st_size <= max_bytes else None
        with os.fdopen(descriptor, "rb") as handle:
            descriptor = -1
            while True:
                chunk = handle.read(IO_CHUNK_BYTES)
                if not chunk:
                    break
                digest.update(chunk)
                if chunks is not None:
                    chunks.append(chunk)
            after = os.fstat(handle.fileno())
        if (
            after.st_size != opened.st_size
            or after.st_mtime_ns != opened.st_mtime_ns
            or after.st_dev != opened.st_dev
            or after.st_ino != opened.st_ino
        ):
            raise RuntimeError("file changed while it was being scanned")
        data = b"".join(chunks) if chunks is not None else None
        return data, digest.hexdigest(), opened
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def scan_directory(scanner: Scanner, root: Path) -> None:
    root = root.resolve(strict=True)
    folded_paths: set[str] = set()
    for current, directories, filenames in os.walk(root, topdown=True, followlinks=False):
        if scanner.stop_requested:
            break
        current_path = Path(current)
        kept_directories: list[str] = []
        for name in sorted(directories):
            candidate = current_path / name
            raw_relative = candidate.relative_to(root).as_posix()
            relative = display_path(raw_relative)
            if name == ".git":
                continue
            path_problem = nonportable_path_reason(raw_relative)
            if path_problem:
                scanner.record_skipped(
                    relative, 0, "directory", "directory", None,
                    f"Directory path is unsafe or non-portable: {path_problem}.",
                    rule_id="UNSAFE_PATH",
                )
                continue
            folded = raw_relative.casefold()
            if folded in folded_paths:
                scanner.record_skipped(
                    relative, 0, "directory", "directory", None,
                    "Directory contains case-colliding paths.",
                    rule_id="CASE_COLLISION",
                )
                continue
            folded_paths.add(folded)
            if is_link_like(candidate):
                scanner.record_skipped(
                    relative, 0, "symlink", "symlink", None,
                    "Directory contains a symlink or junction; it was not followed.",
                    rule_id="SYMLINK",
                )
                continue
            kept_directories.append(name)
        directories[:] = kept_directories

        for name in sorted(filenames):
            if scanner.stop_requested:
                break
            candidate = current_path / name
            raw_relative = candidate.relative_to(root).as_posix()
            relative = display_path(raw_relative)
            path_problem = nonportable_path_reason(raw_relative)
            if path_problem:
                scanner.record_skipped(
                    relative, 0, "file", "file", None,
                    f"File path is unsafe or non-portable: {path_problem}.",
                    rule_id="UNSAFE_PATH",
                )
                continue
            folded = raw_relative.casefold()
            if folded in folded_paths:
                scanner.record_skipped(
                    relative, 0, "file", "file", None,
                    "Directory contains case-colliding paths.",
                    rule_id="CASE_COLLISION",
                )
                continue
            folded_paths.add(folded)
            try:
                metadata = candidate.lstat()
            except OSError as error:
                scanner.add("medium", "coverage", "UNREADABLE_FILE", relative, None,
                            f"File metadata could not be read: {error.__class__.__name__}.")
                scanner.mark_incomplete(f"File metadata could not be read: {relative}")
                continue
            if stat.S_ISLNK(metadata.st_mode) or is_link_like(candidate):
                scanner.record_skipped(
                    relative, metadata.st_size, "symlink", "symlink", None,
                    "Directory contains a symlink or junction; it was not followed.",
                    rule_id="SYMLINK",
                )
                continue
            if not stat.S_ISREG(metadata.st_mode):
                scanner.record_skipped(
                    relative, metadata.st_size, "special", "special", None,
                    "Directory contains a non-regular file; it was not read.",
                    rule_id="SPECIAL_FILE",
                )
                continue
            if len(scanner.files) >= scanner.max_files or scanner.total_bytes + metadata.st_size > scanner.max_total_bytes:
                scanner.reserve_record(relative, metadata.st_size, "file", "file")
                break
            try:
                data, digest, opened = read_regular_file(candidate, metadata, scanner.max_bytes)
            except (OSError, RuntimeError) as error:
                scanner.record_skipped(
                    relative, metadata.st_size, "file", "file", None,
                    f"File could not be read as a stable regular file: {error}.",
                    rule_id="FILE_CHANGED_OR_UNREADABLE",
                )
                continue
            mode = "100755" if opened.st_mode & stat.S_IXUSR else "100644"
            if data is None:
                scanner.record_hashed_only(relative, mode, opened.st_size, digest)
                continue
            scanner.scan_blob(relative, mode, data)


def finding_verdict_for(findings: Iterable[Finding]) -> str:
    severities = {finding.severity for finding in findings}
    if "critical" in severities or "high" in severities:
        return "BLOCK"
    if "medium" in severities:
        return "REVIEW"
    return "NO_OBVIOUS_HIGH_RISK_INDICATORS"


def build_report(scanner: Scanner, source: dict[str, str | None]) -> dict[str, object]:
    sorted_findings = sorted(
        scanner.findings,
        key=lambda item: (-SEVERITY_ORDER[item.severity], item.path, item.line or 0, item.rule_id),
    )
    counts = Counter(finding.severity for finding in sorted_findings)
    finding_verdict = finding_verdict_for(sorted_findings)
    return {
        "schema_version": 1,
        "scanner": {"name": "scan-skill-security", "version": SCANNER_VERSION},
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "source": source,
        "containment": {
            "mode": "git-object-static" if source["type"] == "git" else "directory-static",
            "target_executed": False,
            "symlinks_followed": False,
            "archives_extracted": False,
            "dependencies_installed": False,
            "git_environment_sanitized": source["type"] == "git",
            "git_lazy_fetch_disabled": source["type"] == "git",
        },
        "coverage": {
            "complete": scanner.coverage_complete,
            "notes": scanner.coverage_notes,
            "limits": {
                "max_file_bytes": scanner.max_bytes,
                "max_files": scanner.max_files,
                "max_total_bytes": scanner.max_total_bytes,
                "max_findings": scanner.max_findings,
            },
        },
        "verdict": "INCOMPLETE" if not scanner.coverage_complete else finding_verdict,
        "finding_verdict": finding_verdict,
        "summary": {
            "files": len(scanner.files),
            "bytes": scanner.total_bytes,
            "findings": len(sorted_findings),
            "critical": counts["critical"],
            "high": counts["high"],
            "medium": counts["medium"],
            "low": counts["low"],
            "skipped_files": sum(record.skipped is not None for record in scanner.files),
            "coverage_complete": scanner.coverage_complete,
        },
        "external_domains": sorted(scanner.external_domains),
        "findings": [asdict(finding) for finding in sorted_findings],
        "files": [asdict(record) for record in sorted(scanner.files, key=lambda item: item.path)],
        "limitations": [
            "Static analysis cannot prove that a skill is safe or detect every malicious instruction.",
            "The scan does not execute target code, install dependencies, follow symlinks, or extract archives.",
            "Novel malware, steganography, parser exploits, compromised dependencies, malicious Git history outside the selected commit, and behavior fetched after installation may not be detected.",
            "Directory mode cannot provide the same immutable snapshot guarantee as scanning a Git commit.",
            "Human review is required for the skill instructions, referenced content, provenance, and every medium-or-higher finding.",
        ],
    }


def markdown_report(report: dict[str, object]) -> str:
    source = report["source"]
    summary = report["summary"]
    findings = report["findings"]
    source_label = display_path(str(source.get("url") or source.get("path")))
    commit_label = display_path(str(source.get("commit") or "not applicable"))
    lines = [
        "# Skill Security Scan Report",
        "",
        f"**Verdict:** `{report['verdict']}`",
        "",
        f"- Scanner: `scan-skill-security {report['scanner']['version']}`",
        f"- Source type: `{source['type']}`",
        f"- Source: `{source_label}`",
        f"- Commit: `{commit_label}`",
        f"- Containment: `{report['containment']['mode']}`; target executed: `false`",
        f"- Coverage: {summary['files']} files / {summary['bytes']} bytes; {summary['skipped_files']} skipped",
        f"- Coverage complete: `{str(report['coverage']['complete']).lower()}`",
        f"- Finding verdict: `{report['finding_verdict']}`",
        f"- Failure threshold: `{report.get('execution_policy', {}).get('fail_on', 'not recorded')}`",
        f"- Findings: {summary['critical']} critical, {summary['high']} high, {summary['medium']} medium, {summary['low']} low",
        "",
    ]
    if not report["coverage"]["complete"]:
        lines.extend(["## Coverage notes", ""])
        lines.extend(f"- {note}" for note in report["coverage"]["notes"])
        lines.append("")
    lines.extend(["## Findings", ""])
    if not findings:
        lines.append("No rule matches were found.")
    else:
        for finding in findings:
            location = finding["path"]
            if finding["line"] is not None:
                location += f":{finding['line']}"
            lines.append(f"- **{finding['severity'].upper()}** `{finding['rule_id']}` at `{location}` — {finding['message']}")
    lines.extend(["", "## External domains", ""])
    domains = report["external_domains"]
    if domains:
        lines.extend(f"- `{domain}`" for domain in domains)
    else:
        lines.append("None found in decoded text.")
    lines.extend(["", "## Limitations", ""])
    lines.extend(f"- {item}" for item in report["limitations"])
    lines.append("")
    return "\n".join(lines)


def path_is_within(candidate: Path, root: Path) -> bool:
    try:
        candidate.resolve(strict=False).relative_to(root.resolve(strict=True))
        return True
    except ValueError:
        return False


def validate_output_paths(paths: list[str | None], target_root: Path, overwrite: bool) -> None:
    destinations = [Path(path) for path in paths if path]
    folded: set[str] = set()
    for destination in destinations:
        resolved_key = str(destination.resolve(strict=False)).casefold()
        if resolved_key in folded:
            raise RuntimeError("JSON and Markdown outputs must use different paths")
        folded.add(resolved_key)
        if path_is_within(destination, target_root):
            raise RuntimeError("report output must be outside the scanned target")
        if os.path.lexists(destination):
            if is_link_like(destination):
                raise RuntimeError(f"refusing symlink or junction output path: {destination}")
            if not overwrite:
                raise RuntimeError(f"output already exists; pass --overwrite to replace it: {destination}")


def write_output(path: str | None, content: str, overwrite: bool) -> None:
    if not path:
        return
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    encoded = content.replace("\r\n", "\n").encode("utf-8")
    if not overwrite:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        descriptor = os.open(destination, flags, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        return
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent,
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
    except Exception:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Statically scan an untrusted Codex skill without executing it.")
    parser.add_argument("--version", action="version", version=f"scan-skill-security {SCANNER_VERSION}")
    parser.add_argument("target", nargs="?", help="Local skill directory to scan")
    parser.add_argument("--git-dir", help="Bare or no-checkout Git directory to scan directly")
    parser.add_argument("--ref", default="HEAD", help="Git ref to scan (default: HEAD)")
    parser.add_argument("--source-url", help="Provenance URL recorded in the report")
    parser.add_argument("--json-out", help="Write the complete JSON report to this path")
    parser.add_argument("--markdown-out", help="Write a concise Markdown report to this path")
    parser.add_argument("--max-file-bytes", type=int, default=DEFAULT_MAX_BYTES,
                        help=f"Maximum bytes read into memory per file (default: {DEFAULT_MAX_BYTES})")
    parser.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES,
                        help=f"Maximum file entries scanned (default: {DEFAULT_MAX_FILES})")
    parser.add_argument("--max-total-bytes", type=int, default=DEFAULT_MAX_TOTAL_BYTES,
                        help=f"Maximum aggregate bytes scanned (default: {DEFAULT_MAX_TOTAL_BYTES})")
    parser.add_argument("--max-findings", type=int, default=DEFAULT_MAX_FINDINGS,
                        help=f"Maximum findings retained (default: {DEFAULT_MAX_FINDINGS})")
    parser.add_argument("--git-timeout-seconds", type=int, default=DEFAULT_GIT_TIMEOUT_SECONDS,
                        help=f"Per-command Git timeout (default: {DEFAULT_GIT_TIMEOUT_SECONDS})")
    parser.add_argument("--overwrite", action="store_true",
                        help="Atomically replace existing regular report files")
    parser.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"], default="medium",
                        help="Exit 2 when this severity or higher is found (default: medium)")
    args = parser.parse_args()
    if bool(args.target) == bool(args.git_dir):
        parser.error("provide exactly one local target directory or --git-dir")
    for name in ("max_file_bytes", "max_files", "max_total_bytes", "max_findings", "git_timeout_seconds"):
        if getattr(args, name) < 1:
            parser.error(f"--{name.replace('_', '-')} must be positive")
    return args


def exit_code_for(scanner: Scanner, fail_on: str) -> int:
    if not scanner.coverage_complete:
        return 3
    if fail_on == "none":
        return 0
    threshold = SEVERITY_ORDER[fail_on]
    return 2 if any(SEVERITY_ORDER[finding.severity] >= threshold for finding in scanner.findings) else 0


def main() -> int:
    args = parse_arguments()
    scanner = Scanner(
        args.max_file_bytes,
        args.max_files,
        args.max_total_bytes,
        args.max_findings,
    )
    try:
        if args.git_dir:
            requested_git_dir = Path(args.git_dir)
            if is_link_like(requested_git_dir):
                raise RuntimeError("--git-dir must not be a symlink or junction")
            git_dir = requested_git_dir.resolve(strict=True)
            validate_output_paths([args.json_out, args.markdown_out], git_dir, args.overwrite)
            commit = scan_git(scanner, git_dir, args.ref, args.git_timeout_seconds)
            source = {"type": "git", "path": str(git_dir), "url": args.source_url, "commit": commit, "ref": args.ref}
        else:
            requested_target = Path(args.target)
            if is_link_like(requested_target):
                raise RuntimeError("local target must not be a symlink or junction")
            target = requested_target.resolve(strict=True)
            if not target.is_dir():
                raise RuntimeError("local target must be a directory")
            validate_output_paths([args.json_out, args.markdown_out], target, args.overwrite)
            scan_directory(scanner, target)
            source = {"type": "directory", "path": str(target), "url": args.source_url, "commit": None, "ref": None}
    except (OSError, RuntimeError, UnicodeError, ValueError) as error:
        print(f"scan failed: {error}", file=sys.stderr)
        return 3

    report = build_report(scanner, source)
    report["execution_policy"] = {
        "fail_on": args.fail_on,
        "git_timeout_seconds": args.git_timeout_seconds,
        "existing_outputs_overwritten": args.overwrite,
    }
    json_text = json.dumps(report, ensure_ascii=True, indent=2) + "\n"
    markdown_text = markdown_report(report)
    try:
        write_output(args.json_out, json_text, args.overwrite)
        write_output(args.markdown_out, markdown_text, args.overwrite)
    except OSError as error:
        print(f"report write failed: {error}", file=sys.stderr)
        return 3
    if not args.json_out and not args.markdown_out:
        print(json_text, end="")
    else:
        print(f"verdict={report['verdict']} files={report['summary']['files']} findings={report['summary']['findings']}")

    return exit_code_for(scanner, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
