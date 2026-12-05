"""HMAC-SHA256 webhook signer/verifier with timestamp replay, nonce dedup, and SSRF guard."""
import hashlib
import hmac
import ipaddress
import json
import socket
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse


@dataclass
class CallbackUrlCheck:
    allowed: bool
    url: str
    reason_code: str
    message: str
    resolved_ips: List[str] = field(default_factory=list)


@dataclass
class WebhookVerificationResult:
    valid: bool
    reason_code: str
    message: str
    key_id: Optional[str] = None
    timestamp: Optional[int] = None
    nonce: Optional[str] = None


def _is_blocked_ip(ip_obj: ipaddress._BaseAddress) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_blocked_ip(ip_obj.ipv4_mapped)
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _default_resolver(host: str) -> List[str]:
    infos = socket.getaddrinfo(host, None)
    ips: List[str] = []
    for info in infos:
        addr = info[4][0]
        if "%" in addr:
            addr = addr.split("%", 1)[0]
        if addr not in ips:
            ips.append(addr)
    return ips


def validate_callback_url(
    url: str,
    allow_http_localhost: bool = False,
    resolve_dns: bool = False,
    dns_resolver: Callable[[str], List[str]] = _default_resolver,
) -> CallbackUrlCheck:
    """Validate an A2A push-notification callback URL against SSRF vectors."""
    if not isinstance(url, str) or not url.strip():
        return CallbackUrlCheck(False, str(url), "EMPTY_URL", "Callback URL must be non-empty")

    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()

    if not scheme or not host:
        return CallbackUrlCheck(False, url, "MALFORMED_URL", "Callback URL requires scheme and host")
    if parsed.username or parsed.password:
        return CallbackUrlCheck(False, url, "EMBEDDED_CREDENTIALS", "Callback URL must not embed credentials")
    if parsed.fragment:
        return CallbackUrlCheck(False, url, "URL_FRAGMENT_FORBIDDEN", "Callback URL must not contain fragments")

    is_localhost_name = host in ("localhost", "localhost.localdomain") or host.endswith(".localhost")
    if scheme != "https":
        if not (allow_http_localhost and scheme == "http" and (is_localhost_name or host in ("127.0.0.1", "::1"))):
            return CallbackUrlCheck(False, url, "HTTPS_REQUIRED", f"Callback URL must use https (got {scheme!r})")

    if is_localhost_name and not allow_http_localhost:
        return CallbackUrlCheck(False, url, "LOOPBACK_HOST_BLOCKED", f"Loopback host {host!r} is blocked")

    if host.endswith((".internal", ".local", ".arpa")):
        return CallbackUrlCheck(False, url, "INTERNAL_DOMAIN_BLOCKED", f"Internal domain suffix blocked: {host!r}")

    # Direct IP literal check
    try:
        ip_literal = ipaddress.ip_address(host)
        if _is_blocked_ip(ip_literal):
            if allow_http_localhost and ip_literal.is_loopback:
                return CallbackUrlCheck(True, url, "OK_LOCALHOST", "Allowed localhost loopback", [str(ip_literal)])
            return CallbackUrlCheck(
                False,
                url,
                "BLOCKED_IP_RANGE",
                f"Callback IP {ip_literal} falls in a private, loopback, link-local, or reserved range",
                [str(ip_literal)],
            )
        return CallbackUrlCheck(True, url, "OK", "Callback IP literal allowed", [str(ip_literal)])
    except ValueError:
        pass

    resolved: List[str] = []
    if resolve_dns:
        try:
            resolved = dns_resolver(host)
        except OSError as exc:
            return CallbackUrlCheck(False, url, "DNS_RESOLUTION_FAILED", f"DNS lookup failed for {host!r}: {exc}")
        if not resolved:
            return CallbackUrlCheck(False, url, "DNS_EMPTY", f"DNS returned no addresses for {host!r}")
        for addr in resolved:
            try:
                ip_obj = ipaddress.ip_address(addr)
            except ValueError:
                return CallbackUrlCheck(False, url, "INVALID_RESOLVED_IP", f"Invalid resolved address {addr!r}")
            if _is_blocked_ip(ip_obj):
                if allow_http_localhost and ip_obj.is_loopback:
                    continue
                return CallbackUrlCheck(
                    False,
                    url,
                    "SSRF_RESOLVED_PRIVATE_IP",
                    f"Host {host!r} resolved to blocked IP {ip_obj}",
                    resolved,
                )

    return CallbackUrlCheck(True, url, "OK", "Callback URL passed SSRF checks", resolved)


class NonceStore:
    """Bounded TTL-aware store preventing replay of previously verified webhook nonces."""

    def __init__(self, ttl_seconds: int = 300, max_entries: int = 10000) -> None:
        if ttl_seconds <= 0 or max_entries <= 0:
            raise ValueError("ttl_seconds and max_entries must be > 0")
        self.ttl_seconds = ttl_seconds
        self.max_entries = max_entries
        self._seen: Dict[str, float] = {}

    def _prune(self, now: float) -> None:
        expired = [k for k, exp in self._seen.items() if exp <= now]
        for k in expired:
            del self._seen[k]
        if len(self._seen) > self.max_entries:
            overflow = len(self._seen) - self.max_entries
            oldest = sorted(self._seen.items(), key=lambda kv: kv[1])[:overflow]
            for k, _ in oldest:
                del self._seen[k]

    def check_and_record(self, nonce: str, now: float) -> bool:
        """Return True if nonce is fresh and recorded, False if replayed."""
        self._prune(now)
        if nonce in self._seen:
            return False
        self._seen[nonce] = now + self.ttl_seconds
        return True


def _parse_sig_header(sig_header: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for part in sig_header.split(","):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        out[k.strip()] = v.strip()
    return out


class A2aWebhookVerifier:
    """Signs and verifies A2A push webhook requests using HMAC-SHA256 + replay protection."""

    def __init__(
        self,
        keys: Dict[str, str],
        max_skew_seconds: int = 300,
        clock: Callable[[], float] = time.time,
        nonce_store: Optional[NonceStore] = None,
    ) -> None:
        if not keys:
            raise ValueError("At least one signing key must be configured")
        self.keys: Dict[str, bytes] = {k: v.encode("utf-8") for k, v in keys.items()}
        self.max_skew_seconds = max_skew_seconds
        self._clock = clock
        self.nonce_store = nonce_store or NonceStore(ttl_seconds=max_skew_seconds)

    def _canonical_bytes(self, timestamp: int, nonce: str, raw_body: bytes) -> bytes:
        prefix = f"{timestamp}.{nonce}.".encode("utf-8")
        return prefix + raw_body

    def sign_payload(
        self,
        payload: Any,
        key_id: Optional[str] = None,
        timestamp: Optional[int] = None,
        nonce: Optional[str] = None,
    ) -> Tuple[Dict[str, str], bytes]:
        """Serialize JSON payload and return signed A2A webhook headers + raw body bytes."""
        kid = key_id or next(iter(self.keys))
        if kid not in self.keys:
            raise KeyError(f"Unknown key_id {kid!r}")
        ts = int(self._clock()) if timestamp is None else int(timestamp)
        nc = nonce or uuid.uuid4().hex
        if isinstance(payload, bytes):
            raw_body = payload
        elif isinstance(payload, str):
            raw_body = payload.encode("utf-8")
        else:
            raw_body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")

        mac = hmac.new(self.keys[kid], self._canonical_bytes(ts, nc, raw_body), hashlib.sha256).hexdigest()
        headers = {
            "Content-Type": "application/json",
            "X-A2A-Key-Id": kid,
            "X-A2A-Signature": f"t={ts},n={nc},v1={mac}",
        }
        return headers, raw_body

    def verify_request(
        self,
        headers: Dict[str, str],
        raw_body: bytes,
    ) -> WebhookVerificationResult:
        """Verify HMAC-SHA256 signature, timestamp replay window, and nonce uniqueness."""
        norm_hdrs = {k.lower(): v for k, v in headers.items()}
        sig_hdr = norm_hdrs.get("x-a2a-signature", "")
        if not sig_hdr:
            return WebhookVerificationResult(False, "MISSING_SIGNATURE", "Missing X-A2A-Signature header")

        parsed = _parse_sig_header(sig_hdr)
        ts_raw = parsed.get("t") or norm_hdrs.get("x-a2a-timestamp", "")
        nonce = parsed.get("n") or norm_hdrs.get("x-a2a-nonce", "")
        sig_hex = parsed.get("v1", "")
        key_id = norm_hdrs.get("x-a2a-key-id") or parsed.get("kid") or next(iter(self.keys))

        if key_id not in self.keys:
            return WebhookVerificationResult(False, "UNKNOWN_KEY_ID", f"Unknown signing key_id {key_id!r}")
        if not ts_raw or not nonce or not sig_hex:
            return WebhookVerificationResult(False, "MALFORMED_SIGNATURE", "Signature header requires t, n, and v1 fields")

        try:
            ts = int(ts_raw)
        except ValueError:
            return WebhookVerificationResult(False, "INVALID_TIMESTAMP", f"Non-integer timestamp {ts_raw!r}")

        now = self._clock()
        if abs(now - ts) > self.max_skew_seconds:
            return WebhookVerificationResult(
                False,
                "TIMESTAMP_OUT_OF_WINDOW",
                f"Timestamp {ts} outside +/-{self.max_skew_seconds}s replay window",
                key_id=key_id,
                timestamp=ts,
                nonce=nonce,
            )

        expected = hmac.new(
            self.keys[key_id],
            self._canonical_bytes(ts, nonce, raw_body),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected, sig_hex.lower()):
            return WebhookVerificationResult(
                False,
                "INVALID_HMAC",
                "HMAC-SHA256 signature mismatch",
                key_id=key_id,
                timestamp=ts,
                nonce=nonce,
            )

        if not self.nonce_store.check_and_record(f"{key_id}:{nonce}", now):
            return WebhookVerificationResult(
                False,
                "REPLAYED_NONCE",
                f"Nonce {nonce!r} was already processed",
                key_id=key_id,
                timestamp=ts,
                nonce=nonce,
            )

        return WebhookVerificationResult(
            True,
            "VERIFIED",
            "A2A webhook signature verified",
            key_id=key_id,
            timestamp=ts,
            nonce=nonce,
        )
