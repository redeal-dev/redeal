"""Thread-safe local vault for Redeal MCP bearer tokens, receipts, and key-pinning policy."""

from __future__ import annotations

import hashlib
import importlib.resources
import json
import os
import re
import stat
import tempfile
import threading
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from redeal import SealReceipt
from redeal.jcs import is_lower_hex, parse_strict

REDEAL_DEV_PUBKEY_SHA256 = "sha256:558a69843481afe8db71f05fefeccd6c846a9a0bd079de5c987f74bffd6a7159"
MAX_PUBKEY_FILE_BYTES = 262_144
_PUBKEY_RE = re.compile(r"\Amldsa65:[0-9a-f]{3904}\Z")
_DEAL_ID_RE = re.compile(r"\Ad_[0-9a-f]{64}\Z")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_PINNED_REDEAL_HOSTS = frozenset({"redeal.dev", "api.redeal.dev"})
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def default_vault_path() -> Path:
    """Return the default vault path or REDEAL_MCP_VAULT override."""
    env = os.environ.get("REDEAL_MCP_VAULT")
    if env is not None and env != "":
        return Path(env)
    return Path.home() / ".config" / "redeal" / "mcp-vault.json"


def clean_secret(value: str, label: str = "secret") -> str:
    """Validate and normalize an ASCII printable secret without internal whitespace."""
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string")
    cleaned = value.strip()
    if not cleaned or not cleaned.isascii() or not cleaned.isprintable() or any(c.isspace() for c in cleaned):
        raise ValueError(f"invalid {label}")
    return cleaned


def validate_deal_id(deal_id: str) -> str:
    """Validate a d_<64 hex> deal ID."""
    if not isinstance(deal_id, str) or not _DEAL_ID_RE.match(deal_id):
        raise ValueError(f"invalid deal_id: {deal_id!r}")
    return deal_id


def pubkey_fingerprint(pubkey: str) -> str:
    """Compute sha256:<hex> fingerprint of the decoded 1952-byte ML-DSA-65 public key."""
    if not isinstance(pubkey, str) or not _PUBKEY_RE.match(pubkey):
        raise ValueError("invalid ML-DSA-65 pubkey format (expected mldsa65:<3904 lowercase hex>)")
    raw = bytes.fromhex(pubkey[8:])
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def load_bundled_pubkey() -> str:
    """Load bundled redeal.dev.pubkey and verify its SHA-256 fingerprint."""
    text = importlib.resources.files("redeal_mcp").joinpath("redeal.dev.pubkey").read_text(encoding="utf-8").strip()
    if pubkey_fingerprint(text) != REDEAL_DEV_PUBKEY_SHA256:
        raise ValueError("bundled redeal.dev.pubkey fingerprint mismatch")
    return text


def load_pubkey_file(path: str | Path) -> tuple[str, ...]:
    """Safely load one or more ML-DSA-65 pubkeys from a non-symlink regular file."""
    if isinstance(path, str) and not path.strip():
        raise ValueError("pubkey file path cannot be empty")
    p = Path(path)
    try:
        lst = os.lstat(p)
    except FileNotFoundError as exc:
        raise ValueError(f"pubkey file not found: {p}") from exc
    if stat.S_ISLNK(lst.st_mode):
        raise ValueError(f"refusing symlink pubkey file: {p}")
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError(f"pubkey file must be a regular file: {p}")
    if lst.st_size > MAX_PUBKEY_FILE_BYTES:
        raise ValueError(f"pubkey file exceeds {MAX_PUBKEY_FILE_BYTES} bytes")

    fd = os.open(p, os.O_RDONLY | _O_NOFOLLOW)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"pubkey file must be a regular file: {p}")
        with os.fdopen(fd, "rb", closefd=False) as f:
            data = f.read(MAX_PUBKEY_FILE_BYTES + 1)
    finally:
        os.close(fd)

    if len(data) > MAX_PUBKEY_FILE_BYTES:
        raise ValueError(f"pubkey file exceeds {MAX_PUBKEY_FILE_BYTES} bytes")
    text = data.decode("utf-8")
    keys: list[str] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if not _PUBKEY_RE.match(line):
            raise ValueError("invalid pubkey entry in pubkey file (expected mldsa65:<3904 lowercase hex>)")
        if line in seen:
            raise ValueError("duplicate pubkey in pubkey file")
        seen.add(line)
        keys.append(line)
    if not keys:
        raise ValueError(f"no pubkeys found in {p}")
    return tuple(keys)


@dataclass(frozen=True)
class ServerPolicy:
    """Resolved server URL and ML-DSA-65 key-pinning policy."""

    base_url: str
    pubkeys: tuple[str, ...]
    pinned: bool
    dev_fetch_pubkey: bool
    pubkey_source: str
    fingerprints: tuple[str, ...]


def resolve_policy(
    base_url: str = "https://redeal.dev",
    pubkey_file: str | Path | None = None,
    dev_fetch_pubkey: bool = False,
) -> ServerPolicy:
    """Enforce URL transport security and ML-DSA-65 key-pinning policy."""
    raw_url = str(base_url).strip()
    if not raw_url:
        raise ValueError("base_url cannot be empty")
    parsed = urllib.parse.urlparse(raw_url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        raise ValueError(f"invalid base_url: {base_url!r}")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("base_url must not contain credentials, query, or fragment")

    is_loopback = host in _LOOPBACK_HOSTS
    if scheme != "https" and not is_loopback:
        raise ValueError(f"refusing non-HTTPS URL for non-loopback host: {base_url}")

    if dev_fetch_pubkey and (scheme != "http" or not is_loopback):
        raise ValueError("--dev-fetch-pubkey is only allowed with loopback http:// URLs")
    if dev_fetch_pubkey and pubkey_file is not None:
        raise ValueError("cannot combine --pubkey-file and --dev-fetch-pubkey")

    normalized_url = raw_url.rstrip("/")

    if pubkey_file is not None:
        keys = load_pubkey_file(pubkey_file)
        fps = tuple(pubkey_fingerprint(k) for k in keys)
        return ServerPolicy(
            base_url=normalized_url,
            pubkeys=keys,
            pinned=True,
            dev_fetch_pubkey=False,
            pubkey_source=f"file:{Path(pubkey_file)}",
            fingerprints=fps,
        )

    if scheme == "https" and host in _PINNED_REDEAL_HOSTS:
        pk = load_bundled_pubkey()
        return ServerPolicy(
            base_url=normalized_url,
            pubkeys=(pk,),
            pinned=True,
            dev_fetch_pubkey=False,
            pubkey_source="bundled:redeal.dev.pubkey",
            fingerprints=(pubkey_fingerprint(pk),),
        )

    if dev_fetch_pubkey:
        return ServerPolicy(
            base_url=normalized_url,
            pubkeys=(),
            pinned=False,
            dev_fetch_pubkey=True,
            pubkey_source="dev_fetch:/v1/status",
            fingerprints=(),
        )

    raise ValueError(
        "explicit --pubkey-file or REDEAL_PUBKEY_FILE is required for custom hosts (or --dev-fetch-pubkey on loopback http://)"
    )


def _validate_alias(alias: str) -> str:
    if not isinstance(alias, str):
        raise TypeError("alias must be a string")
    cleaned = alias.strip()
    if not cleaned or len(cleaned) > 128 or any(ord(c) < 0x20 or ord(c) == 0x7F for c in cleaned):
        raise ValueError("invalid alias")
    return cleaned


class Vault:
    """Thread-safe JSON vault enforcing 0700 parent dir, 0600 file, and no symlinks."""

    def __init__(self, path: str | Path | None = None) -> None:
        if path is not None:
            if isinstance(path, str) and not path.strip():
                raise ValueError("vault path cannot be empty")
            self.path = Path(path)
        else:
            self.path = default_vault_path()
        self._lock = threading.RLock()
        self._records: dict[str, dict[str, Any]] = {}
        self._load_existing()

    def _validate_parent(self, *, create: bool) -> None:
        parent = self.path.parent
        try:
            pst = os.lstat(parent)
        except FileNotFoundError:
            if not create:
                return
            parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            pst = os.lstat(parent)
        if stat.S_ISLNK(pst.st_mode):
            raise ValueError(f"refusing symlink vault parent directory: {parent}")
        if not stat.S_ISDIR(pst.st_mode):
            raise ValueError(f"vault parent is not a directory: {parent}")
        if not create:
            if not (pst.st_mode & 0o1000) and (pst.st_mode & 0o022) != 0:
                raise ValueError(f"refusing writable vault parent directory {oct(pst.st_mode & 0o777)}: {parent}")
            return
        if not (pst.st_mode & 0o1000) and (pst.st_mode & 0o777) != 0o700:
            pfd = os.open(parent, os.O_RDONLY | _O_NOFOLLOW)
            try:
                fst = os.fstat(pfd)
                if not stat.S_ISDIR(fst.st_mode):
                    raise ValueError(f"vault parent is not a directory: {parent}")
                os.fchmod(pfd, 0o700)
            finally:
                os.close(pfd)

    def _load_existing(self) -> None:
        with self._lock:
            self._validate_parent(create=False)
            try:
                lst = os.lstat(self.path)
            except FileNotFoundError:
                self._records = {}
                return
            if stat.S_ISLNK(lst.st_mode):
                raise ValueError(f"refusing symlink vault file: {self.path}")
            if not stat.S_ISREG(lst.st_mode):
                raise ValueError(f"vault path must be a regular file: {self.path}")
            if (lst.st_mode & 0o077) != 0:
                raise ValueError(f"refusing vault file with permissive mode {oct(lst.st_mode & 0o777)}; require 0600")

            fd = os.open(self.path, os.O_RDONLY | _O_NOFOLLOW)
            try:
                fst = os.fstat(fd)
                if not stat.S_ISREG(fst.st_mode):
                    raise ValueError(f"vault path must be a regular file: {self.path}")
                if (fst.st_mode & 0o077) != 0:
                    raise ValueError(f"refusing vault file with permissive mode {oct(fst.st_mode & 0o777)}; require 0600")
                with os.fdopen(fd, "rb", closefd=False) as f:
                    raw = f.read()
            finally:
                os.close(fd)

            data = parse_strict(raw)
            if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("records"), dict):
                raise ValueError("invalid vault file format")
            loaded: dict[str, dict[str, Any]] = {}
            for k, v in data["records"].items():
                alias = _validate_alias(k)
                if not isinstance(v, dict):
                    raise TypeError(f"invalid vault record for {alias!r}")
                rec = dict(v)
                if rec.get("receipt") is not None:
                    SealReceipt.from_json(rec["receipt"])
                if rec.get("token") is not None:
                    rec["token"] = clean_secret(rec["token"], "stored token")
                loaded[alias] = rec
            self._records = loaded

    def _save_locked(self) -> None:
        self._validate_parent(create=True)
        try:
            lst = os.lstat(self.path)
            if stat.S_ISLNK(lst.st_mode):
                raise ValueError(f"refusing symlink vault file: {self.path}")
            if not stat.S_ISREG(lst.st_mode):
                raise ValueError(f"vault path must be a regular file: {self.path}")
            if (lst.st_mode & 0o077) != 0:
                raise ValueError(f"refusing vault file with permissive mode {oct(lst.st_mode & 0o777)}; require 0600")
        except FileNotFoundError:
            pass

        payload = json.dumps({"version": 1, "records": self._records}, sort_keys=True, separators=(",", ":"))
        tmp_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.path.parent,
                prefix=f".{self.path.name}.",
                suffix=".tmp",
                delete=False,
            ) as tmp:
                tmp_path = tmp.name
                os.fchmod(tmp.fileno(), 0o600)
                tmp.write(payload)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp_path, self.path)
            tmp_path = None
        finally:
            if tmp_path is not None and os.path.exists(tmp_path):
                os.unlink(tmp_path)

    def save_token(
        self,
        alias: str,
        token: str,
        *,
        deal_id: str | None = None,
        role: str | None = None,
    ) -> dict[str, Any]:
        """Store a bearer token under an alias without echoing the token."""
        key = _validate_alias(alias)
        secret = clean_secret(token, "token")
        if deal_id is not None:
            validate_deal_id(deal_id)
        if role is not None and role not in ("creator", "party"):
            raise ValueError("role must be 'creator' or 'party'")

        with self._lock:
            existing = dict(self._records.get(key) or {})
            prev_deal = existing.get("deal_id")
            token_changed = existing.get("token") not in (None, secret)
            deal_changed = deal_id is not None and prev_deal is not None and prev_deal != deal_id
            if token_changed or deal_changed:
                existing.pop("receipt", None)
                existing.pop("role", None)
                if deal_id is None:
                    existing.pop("deal_id", None)
            existing["alias"] = key
            existing["token"] = secret
            if deal_id is not None:
                existing["deal_id"] = deal_id
            if role is not None:
                existing["role"] = role
            elif "role" not in existing:
                if secret.startswith("ct_"):
                    existing["role"] = "creator"
                elif secret.startswith("it_"):
                    existing["role"] = "party"
            prev_record = self._records.get(key)
            self._records[key] = existing
            try:
                self._save_locked()
            except Exception:
                if prev_record is None:
                    self._records.pop(key, None)
                else:
                    self._records[key] = prev_record
                raise
            out: dict[str, Any] = {"saved": True, "alias": key}
            if existing.get("deal_id"):
                out["deal_id"] = existing["deal_id"]
            return out

    def save_receipt(self, receipt: SealReceipt, *, alias: str | None = None) -> str:
        """Persist a SealReceipt under the given alias (or deal/party fallback)."""
        if not isinstance(receipt, SealReceipt):
            raise TypeError("receipt must be a SealReceipt")
        validate_deal_id(receipt.deal_id)
        with self._lock:
            if alias is not None:
                key = _validate_alias(alias)
            else:
                key = self._find_alias_by_token_locked(receipt.deal_id, receipt.invite_token) or (
                    f"party:{receipt.deal_id}:{receipt.party_index}"
                )
            existing = dict(self._records.get(key) or {})
            existing["alias"] = key
            existing["deal_id"] = receipt.deal_id
            existing["role"] = "party"
            existing["token"] = receipt.invite_token
            existing["receipt"] = receipt.to_dict()
            prev_record = self._records.get(key)
            self._records[key] = existing
            try:
                self._save_locked()
            except Exception:
                if prev_record is None:
                    self._records.pop(key, None)
                else:
                    self._records[key] = prev_record
                raise
            return key

    def _find_alias_by_token_locked(self, deal_id: str, token: str) -> str | None:
        for key, rec in self._records.items():
            rec_deal = rec.get("deal_id")
            if rec_deal is not None and rec_deal != deal_id:
                continue
            if rec.get("token") == token:
                return key
        return None

    def resolve_token(
        self,
        *,
        alias: str | None = None,
        deal_id: str | None = None,
        prefer_role: str | None = None,
    ) -> str:
        """Resolve a bearer token from vault records or REDEAL_TOKEN* environment variables."""
        if deal_id is not None:
            validate_deal_id(deal_id)
        with self._lock:
            if alias is not None:
                key = _validate_alias(alias)
                rec = self._records.get(key)
                if rec is not None:
                    if deal_id is not None and rec.get("deal_id") not in (None, deal_id):
                        raise ValueError(f"alias {key!r} belongs to a different deal_id")
                    tok = rec.get("token") or (rec.get("receipt") or {}).get("invite_token")
                    if tok:
                        return clean_secret(tok, "token")
                env_val = os.environ.get(f"REDEAL_TOKEN_{key}")
                if not env_val and re.fullmatch(r"[A-Za-z0-9_]+", key):
                    env_val = os.environ.get(f"REDEAL_TOKEN_{key.upper()}")
                if env_val:
                    return clean_secret(env_val, f"REDEAL_TOKEN_{key}")
                raise ValueError(f"no token found for alias {key!r}")

            if deal_id is not None:
                matches: list[tuple[str, dict[str, Any], str]] = []
                for key, rec in self._records.items():
                    if rec.get("deal_id") != deal_id:
                        continue
                    tok = rec.get("token") or (rec.get("receipt") or {}).get("invite_token")
                    if tok:
                        matches.append((key, rec, tok))
                if prefer_role == "creator":
                    creators = [m for m in matches if m[1].get("role") == "creator" or m[2].startswith("ct_")]
                    if len(creators) == 1:
                        return clean_secret(creators[0][2], "token")
                    if len(creators) > 1:
                        raise ValueError("multiple creator aliases found for deal_id; specify alias")
                elif prefer_role == "any_prefer_party":
                    parties = [m for m in matches if m[1].get("role") != "creator" and not m[2].startswith("ct_")]
                    if len(parties) == 1:
                        return clean_secret(parties[0][2], "token")
                    if len(parties) > 1:
                        raise ValueError("multiple party aliases found for deal_id; specify alias")
                if prefer_role == "party":
                    parties = [m for m in matches if m[1].get("role") != "creator" and not m[2].startswith("ct_")]
                    if len(parties) == 1:
                        return clean_secret(parties[0][2], "token")
                    if len(parties) > 1:
                        raise ValueError("multiple party aliases found for deal_id; specify alias")
                elif len(matches) == 1 and prefer_role != "creator":
                    return clean_secret(matches[0][2], "token")
                elif len(matches) > 1 and prefer_role is None:
                    raise ValueError("multiple aliases found for deal_id; specify alias")

            env_default = os.environ.get("REDEAL_TOKEN")
            if env_default:
                return clean_secret(env_default, "REDEAL_TOKEN")
            raise ValueError("token required: call redeal_save_token, pass alias, or set REDEAL_TOKEN")

    def get_receipt(
        self,
        deal_id: str,
        *,
        alias: str | None = None,
        token: str | None = None,
    ) -> SealReceipt | None:
        """Retrieve a SealReceipt from the vault without exposing secrets in tool listings."""
        validate_deal_id(deal_id)
        with self._lock:
            if alias is not None:
                key = _validate_alias(alias)
                rec = self._records.get(key)
                if rec is None or rec.get("receipt") is None:
                    return None
                receipt = SealReceipt.from_json(rec["receipt"])
                if receipt.deal_id != deal_id:
                    raise ValueError(f"alias {key!r} receipt belongs to a different deal_id")
                if token is not None and receipt.invite_token != token:
                    raise ValueError(f"alias {key!r} receipt belongs to a different token")
                return receipt

            matches: list[SealReceipt] = []
            for rec in self._records.values():
                raw_receipt = rec.get("receipt")
                if not isinstance(raw_receipt, dict) or raw_receipt.get("deal_id") != deal_id:
                    continue
                if token is not None and raw_receipt.get("invite_token") != token:
                    continue
                matches.append(SealReceipt.from_json(raw_receipt))
            if len(matches) == 1:
                return matches[0]
            if len(matches) > 1:
                raise ValueError("multiple receipts found for deal_id; specify alias")
            return None

    def list_records(self) -> list[dict[str, Any]]:
        """Return non-secret vault metadata (never returns tokens, salts, or sealed inputs)."""
        with self._lock:
            out: list[dict[str, Any]] = []
            for key in sorted(self._records):
                rec = self._records[key]
                entry: dict[str, Any] = {
                    "alias": key,
                    "deal_id": rec.get("deal_id"),
                    "role": rec.get("role"),
                    "has_token": bool(rec.get("token")),
                    "has_receipt": bool(rec.get("receipt")),
                }
                raw_receipt = rec.get("receipt")
                if isinstance(raw_receipt, dict):
                    entry["party_index"] = raw_receipt.get("party_index")
                    entry["commitment"] = raw_receipt.get("commitment")
                out.append(entry)
            return out

    def known_secrets(self) -> list[str]:
        """Internal-only helper returning stored secrets for log/error scrubbing."""
        with self._lock:
            secrets_list: list[str] = []
            for rec in self._records.values():
                tok = rec.get("token")
                if isinstance(tok, str) and tok:
                    secrets_list.append(tok)
                raw_receipt = rec.get("receipt")
                if isinstance(raw_receipt, dict):
                    for field in ("invite_token", "salt"):
                        val = raw_receipt.get(field)
                        if isinstance(val, str) and val and (field == "invite_token" or is_lower_hex(val, 16, 64)):
                            secrets_list.append(val)
            return secrets_list
