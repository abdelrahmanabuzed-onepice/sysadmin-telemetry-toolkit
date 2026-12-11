"""Shared privacy redaction helpers for sysadmin_telemetry."""

from __future__ import annotations

import contextlib
import io
import ipaddress
import os
import re
import stat as stat_mod
import tempfile
from typing import BinaryIO, Iterator, Optional

_LOCAL_IPV4_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
)

_REPARSE_POINT_ATTR = 0x400

_LOCAL_IPV6_NETS = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
)

_IPV4_RE = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")
_BRACKETED_IPV6_RE = re.compile(r"\[([0-9A-Fa-f:.]{2,45})(?:%[A-Za-z0-9._-]+)?\]")
_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9:.])"
    r"((?:(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|"
    r"::(?:ffff:(?:\d{1,3}\.){3}\d{1,3}|"
    r"(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4}|1))(?:%[A-Za-z0-9._-]+)?)"
    r"(?![A-Za-z0-9:.])"
)
_URL_USERINFO_RE = re.compile(r"(?i)([a-z][a-z0-9+.-]{0,15}://)([^/\s@?#]+@)")
_NONNUMERIC_PORT_USERINFO_RE = re.compile(
    r"(?i)(nonnumeric port:\s*['\"]?)((?!\[REDACTED(?:-SECRET)?\b)[^/'\"@\s]+@)"
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)("
    r"\b(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?(?:(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+)?"
    r"|\b(?:X-Goog-Api-Key|X-Api-Key|X-Auth-Token|X-CSRF-Token|X-XSRF-Token|Api-Key|ApiKey)[\"']?\s*:\s*[\"']?"
    r"|(?<!-)\bBearer\s+"
    r"|(?<=-)\bBearer\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r"|(?<!-)\b(?:Basic|Token|ApiKey|Api-Key)\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")(?!\[REDACTED\b|(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED\b)([^\s&,;'\"\]\)}]+)"
)
_KV_SECRET_KEYS = (
    r"password|passwd|pwd|token|secret|secret[_-]?key|private[_-]?key|client[_-]?secret|"
    r"session[_-]?token|id[_-]?token|csrf[_-]?token|x[-_]api[-_]key|x[-_]goog[-_]api[-_]key|"
    r"x[-_]auth[-_]token|x[-_]csrf[-_]token|x?[_-]?csrftoken|x?[_-]?xsrf[_-]?token|"
    r"db[-_]?password|proxy[-_]pass(?:word)?|smtp[-_]pass(?:word)?|api[_-]?key|apikey|"
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|auth"
)
_SECRET_KV_RE = re.compile(
    r"(?i)("
    r"(?:^|(?<=[\s(\[{,;\"'=]))--?(?:" + _KV_SECRET_KEYS + r")\s*(?:=|\s+)\s*[\"']?"
    r"|(?<![A-Za-z0-9_-])(?:" + _KV_SECRET_KEYS + r")[\"']?\s*[:=]\s*[\"']?"
    r"|(?<=-)(?<!\bnon-)\b(?:" + _KV_SECRET_KEYS
    + r")[\"']?\s*[:=]\s*[\"']?(?=(?-i:[^\s\"'&,;\}\])]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")(?!\[REDACTED\b|(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED\b)([^\s&,;'\"\]\)}]+)"
)
_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}|gsk_[A-Za-z0-9_-]{12,}|"
    r"pplx-[A-Za-z0-9_-]{12,}|nvapi-[A-Za-z0-9_-]{12,}|csk-[A-Za-z0-9_-]{12,}|"
    r"AQ\.[A-Za-z0-9_-]{12,}|SG\.(?:[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]+)?|[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,})|hf_[A-Za-z0-9_-]{12,}|"
    r"gh[pousr]_[A-Za-z0-9_-]{12,}|github_pat_[A-Za-z0-9_]{12,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16})\b"
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$|;|,|\]|\}|\)|\"|'|\s))([^/\r\n\s\"';\]},)]+)"
)
_WIN_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|<USER>|\[REDACTED-USER\])(?:[\\/]|$|;|,|\]|\}|\)|\"|'|\s))([^\\/\r\n\"';\]},)]+)"
)


def is_local_ip(ip_str: str) -> bool:
    """Return True if *ip_str* is loopback or in RFC1918/link-local/ULA local ranges."""
    if not isinstance(ip_str, str):
        return False
    clean = ip_str.strip().strip("[]").split("%", 1)[0]
    if not clean:
        return False
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address):
        mapped = addr.ipv4_mapped
        if mapped is not None:
            addr = mapped
        else:
            return addr.is_unspecified or any(addr in net for net in _LOCAL_IPV6_NETS)
    return addr.is_unspecified or any(addr in net for net in _LOCAL_IPV4_NETS)


def redact_public_ips_in_text(text: str) -> str:
    """Mask public IPv4/IPv6 literals while preserving local CIDRs and timestamps/versions."""
    if not isinstance(text, str):
        if text is None:
            return ""
        text = str(text)
    if not text:
        return text

    def _replace_v4(match: re.Match[str]) -> str:
        candidate = match.group(1)
        try:
            ipaddress.IPv4Address(candidate)
        except ValueError:
            return candidate
        return candidate if is_local_ip(candidate) else "[REDACTED-IP]"

    def _replace_v6(match: re.Match[str]) -> str:
        full_tok = match.group(0)
        bare = (match.group(1) if match.lastindex else full_tok).strip("[]").split("%", 1)[0]
        try:
            ipaddress.IPv6Address(bare)
        except ValueError:
            return full_tok
        return full_tok if is_local_ip(bare) else "[REDACTED-IP]"

    cleaned = _BRACKETED_IPV6_RE.sub(_replace_v6, text)
    cleaned = _IPV6_RE.sub(_replace_v6, cleaned)
    return _IPV4_RE.sub(_replace_v4, cleaned)


def redact_windows_user_paths(text: str) -> str:
    """Scrub Windows user profile directory names (forward/backslash) while keeping Public, Default, and All Users."""
    if not isinstance(text, str):
        if text is None:
            return ""
        text = str(text)
    if not text:
        return text
    low = text.lower()
    if ":\\users\\" not in low and ":\\\\users\\\\" not in low and ":/users/" not in low:
        return text
    return _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", text)


def sanitize_command_string(text: str) -> str:
    """Scrub URL userinfo, Bearer/API tokens, Windows profile names, and public IPv4/IPv6."""
    if not isinstance(text, str):
        if text is None:
            return ""
        text = str(text)
    if not text:
        return text
    cleaned = _URL_USERINFO_RE.sub(r"\1[REDACTED-SECRET]@", text)
    cleaned = _NONNUMERIC_PORT_USERINFO_RE.sub(r"\1[REDACTED-SECRET]@", cleaned)
    cleaned = _AUTH_HEADER_RE.sub(r"\1[REDACTED-SECRET]", cleaned)
    cleaned = _SECRET_KV_RE.sub(r"\1[REDACTED-SECRET]", cleaned)
    cleaned = _TOKEN_PREFIX_RE.sub("[REDACTED-SECRET]", cleaned)
    cleaned = redact_windows_user_paths(cleaned)
    cleaned = _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)
    return redact_public_ips_in_text(cleaned)


def has_control_chars(value: object) -> bool:
    """Return True if *value* is not a str or contains ASCII C0/DEL control bytes."""
    if not isinstance(value, str):
        return True
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def is_symlink_or_reparse(path: object) -> bool:
    """Return True if *path* is invalid, unreadable, or a symlink/NTFS junction (ignoring benign cloud-sync files)."""
    try:
        s = os.fspath(path)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return True
    if not isinstance(s, str) or not s.strip() or has_control_chars(s):
        return True
    try:
        if os.path.islink(s):
            return True
        st = os.lstat(s)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat_mod.S_ISLNK(getattr(st, "st_mode", 0)):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & _REPARSE_POINT_ATTR:
        reparse_tag = getattr(st, "st_reparse_tag", 0)
        if reparse_tag in (0, 0xA0000003, 0xA000000C):
            return True
    return False


def has_symlink_or_reparse_ancestor(path: object) -> bool:
    """Return True if *path* or any non-root ancestor directory is a symlink or NTFS junction."""
    try:
        raw = os.fspath(path)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return True
    if not isinstance(raw, str) or not raw.strip() or has_control_chars(raw):
        return True
    try:
        cur = os.path.abspath(raw)
    except (OSError, ValueError):
        return True
    while True:
        parent = os.path.dirname(cur)
        if not cur or parent == cur:
            break
        if is_symlink_or_reparse(cur):
            return True
        cur = parent
    return False


def verify_regular_file_lstat(path: object) -> os.stat_result:
    """Verify *path* has no symlink/reparse ancestors and resolves via lstat to a regular file."""
    try:
        raw = os.fspath(path)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValueError("File path must be a valid string or PathLike object.") from exc
    if not isinstance(raw, str) or not raw.strip() or has_control_chars(raw):
        raise ValueError("File path must be a clean string without control characters.")
    if is_symlink_or_reparse(raw) or has_symlink_or_reparse_ancestor(raw):
        raise ValueError(sanitize_command_string(f"Refusing symlink/reparse path: {raw}"))
    st = os.lstat(raw)
    st_mode = getattr(st, "st_mode", 0)
    if st_mode and not stat_mod.S_ISREG(st_mode):
        raise ValueError(sanitize_command_string(f"Refusing non-regular file: {raw}"))
    return st


def verify_open_regular_handle(
    path: object,
    handle: object,
    pre_stat: Optional[os.stat_result],
) -> Optional[os.stat_result]:
    """Verify an already-open file handle refers to a regular file matching *pre_stat*."""
    fileno_fn = getattr(handle, "fileno", None)
    if not callable(fileno_fn):
        return None
    try:
        fd = fileno_fn()
    except io.UnsupportedOperation:
        return None
    if not isinstance(fd, int) or isinstance(fd, bool):
        return None
    fst = os.fstat(fd)
    fst_mode = getattr(fst, "st_mode", 0)
    raw = os.fspath(path) if isinstance(path, (str, os.PathLike)) else str(path)
    if fst_mode and not stat_mod.S_ISREG(fst_mode):
        raise ValueError(sanitize_command_string(f"Refusing non-regular file: {raw}"))
    if pre_stat is not None:
        pre_ino = getattr(pre_stat, "st_ino", 0)
        fst_ino = getattr(fst, "st_ino", 0)
        pre_dev = getattr(pre_stat, "st_dev", 0)
        fst_dev = getattr(fst, "st_dev", 0)
        if pre_ino and fst_ino and (pre_ino != fst_ino or pre_dev != fst_dev):
            raise ValueError(sanitize_command_string(f"Refusing file modified concurrently during open: {raw}"))
    return fst


def validate_safe_output_path(path: object, *, label: str = "output path") -> str:
    """Reject empty, control-char, or symlink/NTFS-reparse output paths."""
    if not isinstance(path, str) or not path.strip() or has_control_chars(path):
        raise ValueError(f"Invalid empty or control-character {label}.")
    if is_symlink_or_reparse(path) or has_symlink_or_reparse_ancestor(path):
        raise ValueError(sanitize_command_string(f"Refusing symlink/reparse {label}: {path}"))
    abs_out = os.path.abspath(path)
    parent = os.path.dirname(abs_out) or "."
    if is_symlink_or_reparse(parent) or has_symlink_or_reparse_ancestor(parent):
        raise ValueError(sanitize_command_string(f"Refusing symlink/reparse parent directory: {parent}"))
    return path


@contextlib.contextmanager
def _atomic_binary_write(output_path: str) -> Iterator[BinaryIO]:
    abs_out = os.path.abspath(output_path)
    parent = os.path.dirname(abs_out) or "."
    if is_symlink_or_reparse(parent) or has_symlink_or_reparse_ancestor(parent):
        raise ValueError(sanitize_command_string(f"Refusing symlink/reparse parent directory: {parent}"))
    os.makedirs(parent, exist_ok=True)
    if is_symlink_or_reparse(parent) or has_symlink_or_reparse_ancestor(parent) or is_symlink_or_reparse(output_path):
        raise ValueError(sanitize_command_string(f"Refusing symlink/reparse output path: {output_path}"))
    tmp_fd, tmp_name = tempfile.mkstemp(dir=parent, prefix=".sysadmin_", suffix=".tmp")
    handle = os.fdopen(tmp_fd, "wb")
    try:
        yield handle
        handle.flush()
        os.fsync(handle.fileno())
        handle.close()
        if is_symlink_or_reparse(output_path) or has_symlink_or_reparse_ancestor(output_path):
            raise ValueError(sanitize_command_string(f"Refusing symlink/reparse output path: {output_path}"))
        os.replace(tmp_name, output_path)
    except BaseException:
        try:
            if not handle.closed:
                handle.close()
        except OSError:
            pass
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass
        raise


def atomic_write_text(output_path: str, content: str, *, encoding: str = "utf-8", newline: Optional[str] = None) -> None:
    """Atomically write text content via a validated sibling temp file."""
    validate_safe_output_path(output_path, label="output path")
    payload = content if newline == "" else content.replace("\n", os.linesep)
    raw = payload.encode(encoding)
    with _atomic_binary_write(output_path) as out_f:
        out_f.write(raw)
