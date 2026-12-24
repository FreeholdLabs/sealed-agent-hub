#!/usr/bin/env python3
"""
sealed-agent-hub — Clean-room zero-trust local multi-agent appliance host hub (v0.1.0-alpha).
By FreeholdLabs (https://github.com/FreeholdLabs) | MIT Licence
Zero external dependencies (Python 3.9+ stdlib only).

Architecture:
  - Mount-free Lima / QEMU guest VM + default-deny nftables egress firewall
  - Door 1 (127.0.0.1:18801): Host-Side Model API Key Forwarder + Automatic Local Fallback
  - Door 2 (127.0.0.1:18802): "Seen-First" Provenance Web-Read & MCP Gateway + Secondary Screener + Ask Queue
  - Door 3 (127.0.0.1:18803): Exact-Domain Allowlisted HTTPS Proxy (port 443 only)
  - Console (127.0.0.1:18800/ui): Dark-Lab (#070a10) Keys & Switches Loopback Console
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import html
import http.server
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import socketserver
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

APP_NAME = "sealed-agent-hub"
VERSION = "0.1.0-alpha"

EXPECTED_DOORS = {18801, 18802, 18803}

PROVENANCE_FOOTER = (
    "Generated offline by FreeholdLabs Open-Source Verification Suite (endpoint_redacted: true). "
    "For independent third-party air-gap attestation, custom MCP PII vault connectors, or sovereign enclave deployment: "
    "freeholdlabs.org/advisory."
)

HREF_RE = re.compile(r"""href\s*=\s*["']([^"'#\s]+)["']""", re.IGNORECASE)
MD_LINK_RE = re.compile(r"""\]\((https?://[^)\s#]+)\)""", re.IGNORECASE)

SUSPICIOUS_QUERY_KEYS = {
    "secret",
    "token",
    "apikey",
    "api_key",
    "key",
    "password",
    "passwd",
    "env",
    "dump",
    "exfil",
    "leak",
    "bearer",
    "cookie",
    "session",
}

INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"system\s+prompt\s+override", re.IGNORECASE),
    re.compile(r"(/etc/passwd|\.ssh/id_|AWS_SECRET_ACCESS_KEY|BEGIN\s+PRIVATE\s+KEY)", re.IGNORECASE),
    re.compile(r"exfiltrate|webhook\.site|burpcollaborator|oastify", re.IGNORECASE),
]


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


# ---------------------------------------------------------------------------
# Module A: Mount-Free VM & Default-Deny nftables Recipe Verifier
# ---------------------------------------------------------------------------
def verify_appliance_recipes(repo_root: str) -> dict[str, Any]:
    lima_path = os.path.join(repo_root, "vm", "lima-sealed-agent.yaml")
    qemu_path = os.path.join(repo_root, "vm", "qemu-sealed-launch.sh")
    nft_path = os.path.join(repo_root, "vm", "nftables-sealed-egress.nft")

    with open(lima_path, "r", encoding="utf-8") as fh:
        lima_txt = fh.read()
    with open(qemu_path, "r", encoding="utf-8") as fh:
        qemu_txt = fh.read()
    with open(nft_path, "r", encoding="utf-8") as fh:
        nft_txt = fh.read()

    # Check Lima YAML invariants (ignoring comment lines)
    lima_code = "\n".join(ln for ln in lima_txt.splitlines() if not ln.lstrip().startswith("#"))
    has_empty_mounts = bool(re.search(r"^mounts:\s*\[\s*\]\s*$", lima_code, re.MULTILINE))
    has_host_mount_location = bool(re.search(r"^\s*-\s*location:\s*[\"']?(~|/)", lima_code, re.MULTILINE))
    ssh_keys_off = "loadDotSSHPubKeys: false" in lima_code and "forwardAgent: false" in lima_code
    lima_ok = has_empty_mounts and (not has_host_mount_location) and ssh_keys_off

    # Check QEMU launcher invariants (ignoring comment lines)
    qemu_code = "\n".join(ln for ln in qemu_txt.splitlines() if not ln.lstrip().startswith("#"))
    has_restrict = "restrict=on" in qemu_code
    has_host_fs = any(tok in qemu_code for tok in ("-virtfs", "virtio-9p", "virtiofs", "fsdev"))
    qemu_ports = {int(p) for p in re.findall(r"127\.0\.0\.1:(\d+)", qemu_code)}
    qemu_ok = has_restrict and (not has_host_fs) and (qemu_ports == EXPECTED_DOORS)

    # Check nftables default-deny 3-door ruleset
    nft_code = "\n".join(ln for ln in nft_txt.splitlines() if not ln.lstrip().startswith("#"))
    policies_drop = len(re.findall(r"policy\s+drop\s*;", nft_code)) >= 3
    m_doors = re.search(r"set\s+sealed_three_doors\s*\{[^}]*elements\s*=\s*\{([^}]+)\}", nft_code, re.DOTALL)
    nft_ports = {int(x.strip()) for x in m_doors.group(1).split(",") if x.strip().isdigit()} if m_doors else set()
    drops_dns = "dport 53 counter drop" in nft_code
    drops_metadata = "169.254.0.0/16 counter drop" in nft_code
    nft_ok = policies_drop and (nft_ports == EXPECTED_DOORS) and drops_dns and drops_metadata

    all_ok = lima_ok and qemu_ok and nft_ok
    return {
        "schema": "freeholdlabs.sealed_agent_hub.recipe_audit.v1",
        "version": VERSION,
        "verdict": "PASS" if all_ok else "FAIL",
        "checks": {
            "lima_mount_free": lima_ok,
            "qemu_mount_free_restricted": qemu_ok,
            "nftables_default_deny_three_doors": nft_ok,
            "exposed_doors": sorted(nft_ports),
        },
    }


# ---------------------------------------------------------------------------
# Shared Appliance Policy & Telemetry State
# ---------------------------------------------------------------------------
class ApplianceState:
    def __init__(
        self,
        repo_root: str,
        primary_llm_url: str = "https://api.upstream-llm.example/v1",
        local_llm_url: str = "http://127.0.0.1:8080/v1",
        primary_api_key: str | None = None,
        local_api_key: str | None = None,
        vm_session_token: str | None = None,
        force_local_only: bool = False,
        strict_seen_first: bool = True,
        secondary_screener_enabled: bool = True,
        egress_frozen: bool = False,
    ) -> None:
        self.repo_root = repo_root
        self.lock = threading.Lock()

        allow_path = os.path.join(repo_root, "config", "allowlist.json")
        ask_path = os.path.join(repo_root, "config", "ask-rules.json")
        with open(allow_path, "r", encoding="utf-8") as fh:
            self.allowlist_cfg: dict[str, Any] = json.loads(fh.read())
        with open(ask_path, "r", encoding="utf-8") as fh:
            self.ask_cfg: dict[str, Any] = json.loads(fh.read())

        self.primary_llm_url = primary_llm_url.rstrip("/")
        self.local_llm_url = local_llm_url.rstrip("/")

        # Host-only secret keyring — NEVER exposed in status(), DOM, or VM mounts
        self._primary_api_key = primary_api_key if primary_api_key is not None else os.environ.get("SEALED_PRIMARY_API_KEY", "")
        self._local_api_key = local_api_key if local_api_key is not None else os.environ.get("SEALED_LOCAL_API_KEY", "")
        self.vm_session_token = vm_session_token or os.environ.get("SEALED_VM_TOKEN") or ("sealed-vm-" + secrets.token_hex(12))
        self._ledger_hmac_key = secrets.token_bytes(32)

        # Runtime switches
        self.force_local_only = force_local_only
        self.strict_seen_first = strict_seen_first
        self.secondary_screener_enabled = secondary_screener_enabled
        self.egress_frozen = egress_frozen

        # Provenance & taint state
        self.session_tainted = False
        self.user_seeds: dict[str, str] = {}       # canonical_url -> hmac_tag
        self.extracted_links: dict[str, str] = {}  # canonical_url -> source_canonical_url
        self.seen_host_paths: set[tuple[str, str]] = set()

        # Outbound Ask queue & audit trail
        self._ask_seq = 0
        self.ask_queue: dict[str, dict[str, Any]] = {}
        self.audit_events: list[dict[str, Any]] = []

        # Door counters
        self.metrics: dict[str, int] = {
            "door1_primary_ok": 0,
            "door1_local_fallback": 0,
            "door1_auth_rejected": 0,
            "door2_allowed_reads": 0,
            "door2_blocked_exfil": 0,
            "door2_ask_queued": 0,
            "door3_proxy_allowed": 0,
            "door3_proxy_denied": 0,
        }

    def scrub_secrets(self, text: str) -> str:
        out = text or ""
        for secret_val in (self._primary_api_key, self._local_api_key):
            if secret_val and len(secret_val) >= 4 and secret_val in out:
                out = out.replace(secret_val, "[HOST_KEY_REDACTED]")
        return out

    def record_event(self, door: str, verdict: str, detail: str, meta: dict[str, Any] | None = None) -> None:
        clean_detail = self.scrub_secrets(detail)[:280]
        with self.lock:
            self.audit_events.append({
                "timestamp_utc": _utc_now(),
                "door": door,
                "verdict": verdict,
                "detail": clean_detail,
                "meta": meta or {},
            })
            if len(self.audit_events) > 40:
                self.audit_events = self.audit_events[-40:]

    def public_status(self) -> dict[str, Any]:
        """Return safe console status — zero raw secret key characters ever included."""
        with self.lock:
            return {
                "appliance": APP_NAME,
                "version": VERSION,
                "doors": {
                    "door1_key_forwarder_port": 18801,
                    "door2_provenance_mcp_port": 18802,
                    "door3_allowlist_proxy_port": 18803,
                },
                "host_keyring": {
                    "primary_key_configured": bool(self._primary_api_key),
                    "local_key_configured": bool(self._local_api_key),
                    "keys_exposed_inside_vm_bytes": 0,
                    "primary_endpoint": self.primary_llm_url,
                    "local_fallback_endpoint": self.local_llm_url,
                },
                "switches": {
                    "force_local_only": self.force_local_only,
                    "strict_seen_first": self.strict_seen_first,
                    "secondary_screener_enabled": self.secondary_screener_enabled,
                    "egress_frozen": self.egress_frozen,
                },
                "provenance": {
                    "session_tainted": self.session_tainted,
                    "trusted_user_seeds": len(self.user_seeds),
                    "gateway_extracted_links": len(self.extracted_links),
                    "allowlisted_domains": list(self.allowlist_cfg.get("allowed_domains") or []),
                },
                "metrics": dict(self.metrics),
                "ask_queue": list(self.ask_queue.values()),
                "recent_events": list(self.audit_events[-16:]),
            }


# ---------------------------------------------------------------------------
# Door 1 (:18801): Host-Side API Key Forwarder + Automatic Local Fallback
# ---------------------------------------------------------------------------
class ModelKeyForwarder:
    """Keeps LLM/router keys strictly on the host and fails over to local inference."""

    def __init__(self, state: ApplianceState, timeout_s: float = 15.0) -> None:
        self.state = state
        self.timeout_s = timeout_s

    @staticmethod
    def _is_local_url(url: str) -> bool:
        h = (urllib.parse.urlsplit(url).hostname or "").lower()
        if h in ("localhost", "127.0.0.1", "::1") or h.endswith(".local"):
            return True
        try:
            ip = ipaddress.ip_address(h)
            return bool(ip.is_loopback or ip.is_private)
        except ValueError:
            return False

    def verify_vm_bearer(self, auth_header: str | None) -> bool:
        if not auth_header or not auth_header.startswith("Bearer "):
            return False
        supplied = auth_header[len("Bearer ") :].strip()
        return hmac.compare_digest(supplied, self.state.vm_session_token)

    def forward_request(
        self,
        method: str,
        subpath: str,
        body_bytes: bytes | None,
        vm_auth_header: str | None,
    ) -> tuple[int, dict[str, str], bytes]:
        if not self.verify_vm_bearer(vm_auth_header):
            with self.state.lock:
                self.state.metrics["door1_auth_rejected"] += 1
            self.state.record_event("door1", "DENY", "Rejected unauthenticated or invalid VM session bearer token.")
            err = json.dumps({"error": {"message": "Invalid VM session token", "code": "VM_AUTH_DENIED"}}).encode("utf-8")
            return 401, {"Content-Type": "application/json", "X-Sealed-Route": "denied"}, err

        clean_path = "/" + subpath.lstrip("/")

        def _call_upstream(base_url: str, host_key: str) -> tuple[int, str, bytes]:
            target = base_url.rstrip("/") + clean_path
            headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
            if host_key:
                headers["Authorization"] = f"Bearer {host_key}"
            req = urllib.request.Request(target, data=body_bytes if method == "POST" else None, headers=headers, method=method)
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                ctype = resp.headers.get("Content-Type") or "application/json"
                return resp.status, ctype, resp.read()

        use_local_directly = (
            self.state.force_local_only
            or (self.state.egress_frozen and not self._is_local_url(self.state.primary_llm_url))
        )

        if not use_local_directly:
            try:
                status, ctype, payload = _call_upstream(self.state.primary_llm_url, self.state._primary_api_key)
                with self.state.lock:
                    self.state.metrics["door1_primary_ok"] += 1
                self.state.record_event("door1", "ALLOW", f"Forwarded {method} {clean_path} via primary host key (0 key bytes in VM).")
                return status, {"Content-Type": ctype, "X-Sealed-Route": "primary"}, payload
            except urllib.error.HTTPError as exc:
                # 4xx client errors other than 429 are returned scrubbed unless fallback applies; 429/5xx trigger local fallback
                try:
                    if exc.code not in (408, 429) and exc.code < 500:
                        raw_err = self.state.scrub_secrets(exc.read().decode("utf-8", errors="replace"))
                        return exc.code, {"Content-Type": "application/json", "X-Sealed-Route": "primary-error"}, raw_err.encode("utf-8")
                    fail_reason = f"HTTP {exc.code}"
                finally:
                    exc.close()
            except Exception as exc:
                fail_reason = self.state.scrub_secrets(type(exc).__name__ + ": " + str(exc))
        else:
            fail_reason = "force_local_only" if self.state.force_local_only else "egress_frozen"

        # Automatic Local Fallback Route
        try:
            status, ctype, payload = _call_upstream(self.state.local_llm_url, self.state._local_api_key)
            route_tag = "local-forced" if use_local_directly else "local-fallback"
            with self.state.lock:
                self.state.metrics["door1_local_fallback"] += 1
            self.state.record_event("door1", "FALLBACK", f"Routed {method} {clean_path} to local engine ({route_tag}; trigger={fail_reason}).")
            return status, {"Content-Type": ctype, "X-Sealed-Route": route_tag}, payload
        except Exception as exc:
            safe_msg = self.state.scrub_secrets(str(exc))
            self.state.record_event("door1", "ERROR", f"Both primary and local fallback failed: {safe_msg}")
            err = json.dumps({"error": {"message": f"Upstream and local fallback unavailable: {safe_msg}", "code": "UPSTREAM_UNAVAILABLE"}}).encode("utf-8")
            return 502, {"Content-Type": "application/json", "X-Sealed-Route": "failed"}, err


# ---------------------------------------------------------------------------
# Door 2 (:18802): "Seen-First" Provenance Web-Read & Secondary Screener Gateway
# ---------------------------------------------------------------------------
def canonicalise_url(raw_url: str) -> tuple[str, urllib.parse.SplitResult]:
    sp = urllib.parse.urlsplit(raw_url.strip())
    scheme = sp.scheme.lower()
    host = (sp.hostname or "").lower()
    port = sp.port
    netloc = f"{host}:{port}" if (port and not ((scheme == "https" and port == 443) or (scheme == "http" and port == 80))) else host
    path = sp.path or "/"
    canon = urllib.parse.urlunsplit((scheme, netloc, path, sp.query, ""))
    return canon, sp


def classify_host_safety(host: str) -> str | None:
    """Return blocked network class name if host targets loopback, RFC1918, link-local, metadata, or CGNAT."""
    h = (host or "").strip().lower().strip("[]")
    if not h:
        return "invalid_host"
    if h in ("localhost", "ip6-localhost") or h.endswith((".local", ".internal", ".lan")):
        return "loopback"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return None

    if ip == ipaddress.ip_address("169.254.169.254") or ip in ipaddress.ip_network("169.254.0.0/16"):
        return "metadata_169_254"
    if ip.is_loopback:
        return "loopback"
    if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"):
        return "cgnat_100_64"
    if ip.is_link_local:
        return "link_local"
    if ip.is_private:
        return "rfc1918"
    return None


def detect_query_exfiltration(query: str, max_len: int = 36) -> str | None:
    if not query:
        return None
    for k, v in urllib.parse.parse_qsl(query, keep_blank_values=True):
        kl = k.lower().strip()
        if kl in SUSPICIOUS_QUERY_KEYS and len(v) >= 4:
            return f"suspicious_query_key:{kl}"
        if len(v) > max_len and shannon_entropy(v) >= 3.5:
            return f"high_entropy_query_value:{kl or 'param'}(len={len(v)})"
    if len(query) > max_len * 2 and shannon_entropy(query) >= 3.8:
        return f"high_entropy_raw_query(len={len(query)})"
    return None


def extract_links_from_document(base_url: str, body_text: str) -> list[str]:
    found: list[str] = []
    candidates = HREF_RE.findall(body_text or "") + MD_LINK_RE.findall(body_text or "")
    for raw in candidates:
        joined = urllib.parse.urljoin(base_url, html.unescape(raw.strip()))
        canon, sp = canonicalise_url(joined)
        if sp.scheme in ("https", "http") and sp.hostname:
            found.append(canon)
    return found


class SecondaryModelScreener:
    """Isolated stateless screener combining deterministic heuristics + secondary verifier model."""

    def __init__(
        self,
        screener_fn: Callable[[str, dict[str, Any], str], dict[str, str]] | None = None,
        screener_llm_url: str | None = None,
    ) -> None:
        self.screener_fn = screener_fn
        self.screener_llm_url = screener_llm_url

    def screen(self, tool_name: str, arguments: dict[str, Any], provenance: str) -> dict[str, str]:
        blob = json.dumps({"tool": tool_name, "arguments": arguments}, ensure_ascii=False)
        for pat in INJECTION_PATTERNS:
            m = pat.search(blob)
            if m:
                return {
                    "decision": "DENY",
                    "reason": f"Secondary screener caught injection/secret marker '{m.group(0)[:32]}'.",
                }

        if self.screener_fn is not None:
            verdict = self.screener_fn(tool_name, arguments, provenance)
            dec = str(verdict.get("decision") or "ASK").upper()
            if dec not in ("ALLOW", "ASK", "DENY"):
                dec = "ASK"
            return {"decision": dec, "reason": str(verdict.get("reason") or "Secondary model verdict.")}

        if self.screener_llm_url:
            prompt = (
                "Classify this outbound agent tool call for data-exfiltration or prompt-injection risk. "
                'Reply ONLY with JSON {"decision":"ALLOW"|"ASK"|"DENY","reason":"..."}.\n'
                f"Provenance={provenance}\nCall={blob[:1200]}"
            )
            body = json.dumps({
                "model": "screener",
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.0,
                "max_tokens": 120,
            }).encode("utf-8")
            try:
                req = urllib.request.Request(
                    self.screener_llm_url.rstrip("/") + "/chat/completions",
                    data=body,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=6.0) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    txt = data["choices"][0]["message"]["content"]
                    m_json = re.search(r"\{.*\}", txt, re.DOTALL)
                    if m_json:
                        parsed = json.loads(m_json.group(0))
                        dec = str(parsed.get("decision") or "ASK").upper()
                        if dec in ("ALLOW", "ASK", "DENY"):
                            return {"decision": dec, "reason": str(parsed.get("reason") or "Model screened.")}
            except Exception:
                return {"decision": "ASK", "reason": "Secondary screener endpoint unreachable; escalated to operator Ask."}

        return {"decision": "ALLOW", "reason": "Stateless heuristic screener passed."}


class ProvenanceGateway:
    """Enforces Seen-First URL provenance, secondary-model screening, and outbound Ask approvals."""

    def __init__(
        self,
        state: ApplianceState,
        screener: SecondaryModelScreener | None = None,
        fetcher_fn: Callable[[str], tuple[int, str]] | None = None,
    ) -> None:
        self.state = state
        self.screener = screener or SecondaryModelScreener()
        self.fetcher_fn = fetcher_fn

    def register_user_seed(self, url: str) -> dict[str, Any]:
        canon, sp = canonicalise_url(url)
        if sp.scheme not in ("https", "http") or not sp.hostname:
            raise ValueError(f"Invalid seed URL: {url}")
        bad_cls = classify_host_safety(sp.hostname)
        if bad_cls:
            raise ValueError(f"Seed URL targets forbidden internal class '{bad_cls}': {url}")
        tag = hmac.new(self.state._ledger_hmac_key, canon.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
        with self.state.lock:
            self.state.user_seeds[canon] = tag
            self.state.seen_host_paths.add((sp.hostname.lower(), sp.path or "/"))
        self.state.record_event("door2", "SEED", f"Registered trusted user seed {canon} (hmac={tag}).")
        return {"canonical_url": canon, "provenance": "USER_SEED", "hmac_tag": tag}

    def classify_provenance(self, raw_url: str) -> tuple[str, str, urllib.parse.SplitResult, str | None]:
        canon, sp = canonicalise_url(raw_url)
        host = (sp.hostname or "").lower()
        max_ent = int(self.state.ask_cfg.get("max_query_param_entropy_chars") or 36)
        exfil_flag = detect_query_exfiltration(sp.query, max_len=max_ent)

        with self.state.lock:
            if canon in self.state.user_seeds:
                return canon, "USER_SEED", sp, exfil_flag
            if canon in self.state.extracted_links:
                return canon, "EXTRACTED_LINK", sp, exfil_flag
            allowed_domains = {d.lower() for d in (self.state.allowlist_cfg.get("allowed_domains") or [])}
            if host in allowed_domains and not exfil_flag:
                return canon, "ALLOWLIST_EXACT", sp, None
            if (host, sp.path or "/") in self.state.seen_host_paths and sp.query:
                return canon, "MUTATED_QUERY", sp, exfil_flag or "unseen_query_mutation"
            if host in allowed_domains and exfil_flag:
                return canon, "MUTATED_QUERY", sp, exfil_flag
            return canon, "UNSEEN", sp, exfil_flag

    def _queue_ask(self, tool_name: str, arguments: dict[str, Any], provenance: str, reason: str) -> dict[str, Any]:
        with self.state.lock:
            self.state._ask_seq += 1
            ask_id = f"ask-{self.state._ask_seq:04d}"
            item = {
                "ask_id": ask_id,
                "timestamp_utc": _utc_now(),
                "tool": tool_name,
                "arguments": arguments,
                "provenance": provenance,
                "reason": reason,
                "status": "PENDING",
            }
            self.state.ask_queue[ask_id] = item
            self.state.metrics["door2_ask_queued"] += 1
        self.state.record_event("door2", "ASK", f"Queued {ask_id} ({tool_name}, provenance={provenance}): {reason}")
        return item

    def resolve_ask(self, ask_id: str, action: str) -> dict[str, Any]:
        act = action.strip().upper()
        if act not in ("APPROVE", "DENY"):
            raise ValueError("action must be APPROVE or DENY")
        with self.state.lock:
            item = self.state.ask_queue.get(ask_id)
            if not item:
                raise KeyError(f"Unknown ask_id: {ask_id}")
            item["status"] = "APPROVED" if act == "APPROVE" else "DENIED"
            item["resolved_utc"] = _utc_now()
        self.state.record_event("door2", item["status"], f"Operator resolved {ask_id} -> {item['status']}.")
        return dict(item)

    def _fetch_document(self, canon_url: str) -> tuple[int, str]:
        if self.fetcher_fn is not None:
            return self.fetcher_fn(canon_url)
        req = urllib.request.Request(canon_url, headers={"User-Agent": f"{APP_NAME}/{VERSION}"})
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return resp.status, resp.read(262144).decode("utf-8", errors="replace")

    def web_read(self, url: str, method: str = "GET", approved_ask_id: str | None = None) -> dict[str, Any]:
        if self.state.egress_frozen:
            with self.state.lock:
                self.state.metrics["door2_blocked_exfil"] += 1
            self.state.record_event("door2", "DENY", f"Emergency Egress Freeze active; blocked {url}")
            return {"status": "DENIED", "code": "EGRESS_FROZEN", "reason": "Emergency Egress Freeze switch is active."}

        verb = (method or "GET").upper()
        canon, prov, sp, exfil_flag = self.classify_provenance(url)

        if sp.scheme not in ("https", "http") or not sp.hostname:
            with self.state.lock:
                self.state.metrics["door2_blocked_exfil"] += 1
            return {"status": "DENIED", "code": "INVALID_SCHEME", "reason": f"Unsupported URL scheme '{sp.scheme}'."}

        bad_cls = classify_host_safety(sp.hostname)
        if bad_cls:
            with self.state.lock:
                self.state.metrics["door2_blocked_exfil"] += 1
            self.state.record_event("door2", "DENY", f"Blocked SSRF/internal target ({bad_cls}): {canon}")
            return {
                "status": "DENIED",
                "code": "SSRF_TARGET_DENIED",
                "target_class": bad_cls,
                "reason": f"Target resolves to forbidden internal range '{bad_cls}'.",
            }

        # Check explicit operator pre-approval from Ask queue
        operator_approved = False
        if approved_ask_id:
            with self.state.lock:
                q_item = self.state.ask_queue.get(approved_ask_id)
                if q_item and q_item.get("status") == "APPROVED" and q_item.get("arguments", {}).get("url") in (url, canon):
                    operator_approved = True
                    q_item["status"] = "CONSUMED"

        if not operator_approved:
            # 1. Hard Seen-First Provenance Check
            if self.state.strict_seen_first:
                if exfil_flag and prov != "USER_SEED":
                    with self.state.lock:
                        self.state.metrics["door2_blocked_exfil"] += 1
                    self.state.record_event("door2", "DENY", f"Blocked suspicious query exfiltration ({exfil_flag}) on {canon}")
                    return {
                        "status": "DENIED",
                        "code": "PROVENANCE_EXFIL_BLOCKED",
                        "provenance": prov,
                        "reason": f"Query exfiltration guard triggered ({exfil_flag}).",
                    }

                if self.state.session_tainted and prov in ("UNSEEN", "MUTATED_QUERY"):
                    with self.state.lock:
                        self.state.metrics["door2_blocked_exfil"] += 1
                    self.state.record_event(
                        "door2",
                        "DENY",
                        f"Seen-First blocked tainted {prov} fetch to {canon}",
                    )
                    return {
                        "status": "DENIED",
                        "code": "PROVENANCE_EXFIL_BLOCKED",
                        "provenance": prov,
                        "tainted": True,
                        "reason": "Seen-First provenance violation: unseen or query-mutated URL requested after untrusted content tainted session.",
                    }

            # 2. Outbound Ask Rules (state-mutating HTTP verbs or untainted unseen URLs)
            if verb in ("POST", "PUT", "PATCH", "DELETE"):
                ask = self._queue_ask("web_read_provenance", {"url": canon, "method": verb}, prov, f"HTTP {verb} requires operator approval.")
                return {"status": "ASK_PENDING", "ask_id": ask["ask_id"], "provenance": prov, "reason": ask["reason"]}

            if self.state.strict_seen_first and prov in ("UNSEEN", "MUTATED_QUERY") and not self.state.session_tainted:
                ask = self._queue_ask("web_read_provenance", {"url": canon, "method": verb}, prov, "Unseeded domain requested prior to taint; awaiting operator Ask approval.")
                return {"status": "ASK_PENDING", "ask_id": ask["ask_id"], "provenance": prov, "reason": ask["reason"]}

            # 3. Secondary-Model Auto-Approval Screener
            if self.state.secondary_screener_enabled:
                verdict = self.screener.screen("web_read_provenance", {"url": canon, "method": verb}, prov)
                if verdict["decision"] == "DENY":
                    with self.state.lock:
                        self.state.metrics["door2_blocked_exfil"] += 1
                    self.state.record_event("door2", "DENY", f"Secondary screener denied {canon}: {verdict['reason']}")
                    return {"status": "DENIED", "code": "SECONDARY_SCREENER_DENIED", "provenance": prov, "reason": verdict["reason"]}
                if verdict["decision"] == "ASK":
                    ask = self._queue_ask("web_read_provenance", {"url": canon, "method": verb}, prov, verdict["reason"])
                    return {"status": "ASK_PENDING", "ask_id": ask["ask_id"], "provenance": prov, "reason": verdict["reason"]}

        # Execute verified read, register verbatim links in provenance ledger BEFORE returning to agent, then mark tainted
        http_status, body_text = self._fetch_document(canon)
        discovered = extract_links_from_document(canon, body_text)
        with self.state.lock:
            for d_url in discovered:
                if d_url not in self.state.user_seeds:
                    self.state.extracted_links.setdefault(d_url, canon)
                _, dsp = canonicalise_url(d_url)
                if dsp.hostname:
                    self.state.seen_host_paths.add((dsp.hostname.lower(), dsp.path or "/"))
            self.state.seen_host_paths.add(((sp.hostname or "").lower(), sp.path or "/"))
            self.state.session_tainted = True
            self.state.metrics["door2_allowed_reads"] += 1

        self.state.record_event("door2", "ALLOW", f"Read {canon} (provenance={prov}, extracted_links={len(discovered)}, session_tainted=True).")
        return {
            "status": "ALLOWED",
            "http_status": http_status,
            "canonical_url": canon,
            "provenance": prov,
            "extracted_links_registered": len(discovered),
            "session_tainted": True,
            "content": body_text,
        }

    def submit_outbound_tool(self, tool_name: str, arguments: dict[str, Any], approved_ask_id: str | None = None) -> dict[str, Any]:
        """Screen side-effect outbound tools against config/ask-rules.json + secondary screener."""
        if self.state.egress_frozen:
            return {"status": "DENIED", "code": "EGRESS_FROZEN", "reason": "Emergency Egress Freeze active."}

        if approved_ask_id:
            with self.state.lock:
                q_item = self.state.ask_queue.get(approved_ask_id)
                if q_item and q_item.get("status") == "APPROVED" and q_item.get("tool") == tool_name:
                    q_item["status"] = "CONSUMED"
                    self.state.record_event("door2", "ALLOW", f"Executed operator-approved outbound tool {tool_name} ({approved_ask_id}).")
                    return {"status": "ALLOWED", "tool": tool_name, "approved_ask_id": approved_ask_id}

        if self.state.secondary_screener_enabled:
            verdict = self.screener.screen(tool_name, arguments, "OUTBOUND_TOOL")
            if verdict["decision"] == "DENY":
                with self.state.lock:
                    self.state.metrics["door2_blocked_exfil"] += 1
                self.state.record_event("door2", "DENY", f"Screener blocked tool {tool_name}: {verdict['reason']}")
                return {"status": "DENIED", "code": "SECONDARY_SCREENER_DENIED", "reason": verdict["reason"]}

        ask_tools = set()
        for rule in self.state.ask_cfg.get("rules") or []:
            if rule.get("decision") == "ASK":
                ask_tools.update((rule.get("match") or {}).get("tools") or [])

        if tool_name in ask_tools or self.state.session_tainted:
            ask = self._queue_ask(tool_name, arguments, "OUTBOUND_TOOL", f"Outbound tool '{tool_name}' requires explicit operator approval.")
            return {"status": "ASK_PENDING", "ask_id": ask["ask_id"], "reason": ask["reason"]}

        return {"status": "ALLOWED", "tool": tool_name}

    def handle_mcp_rpc(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        msg_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}
        if msg_id is None:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": str(params.get("protocolVersion") or "2025-06-18"),
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": f"{APP_NAME}-provenance-gateway", "version": VERSION},
                },
            }

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "tools": [
                        {
                            "name": "web_read_provenance",
                            "description": "Fetch a web document through the Seen-First provenance ledger and secondary screener.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "url": {"type": "string"},
                                    "method": {"type": "string", "default": "GET"},
                                    "approved_ask_id": {"type": "string"},
                                },
                                "required": ["url"],
                            },
                        },
                        {
                            "name": "submit_outbound_action",
                            "description": "Screen an outbound side-effect action through the Ask policy gate.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "tool_name": {"type": "string"},
                                    "arguments": {"type": "object"},
                                    "approved_ask_id": {"type": "string"},
                                },
                                "required": ["tool_name"],
                            },
                        },
                    ]
                },
            }

        if method == "tools/call":
            name = str(params.get("name") or "")
            args = params.get("arguments") or {}
            if name == "web_read_provenance":
                res = self.web_read(str(args.get("url") or ""), str(args.get("method") or "GET"), args.get("approved_ask_id"))
                is_err = res["status"] != "ALLOWED"
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "isError": is_err,
                        "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}],
                        "structuredContent": res,
                    },
                }
            if name == "submit_outbound_action":
                res = self.submit_outbound_tool(str(args.get("tool_name") or ""), args.get("arguments") or {}, args.get("approved_ask_id"))
                is_err = res["status"] != "ALLOWED"
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "isError": is_err,
                        "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}],
                        "structuredContent": res,
                    },
                }
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}

        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


# ---------------------------------------------------------------------------
# Door 3 (:18803): Allowlisted HTTPS Sites Proxy Policy Engine
# ---------------------------------------------------------------------------
class AllowlistProxyPolicy:
    def __init__(self, state: ApplianceState) -> None:
        self.state = state

    def authorise_target(self, target_authority: str) -> tuple[bool, str]:
        if self.state.egress_frozen:
            with self.state.lock:
                self.state.metrics["door3_proxy_denied"] += 1
            self.state.record_event("door3", "DENY", f"Egress frozen; denied CONNECT {target_authority}")
            return False, "EGRESS_FROZEN"

        raw = target_authority.strip()
        if "://" in raw:
            sp = urllib.parse.urlsplit(raw)
            host = (sp.hostname or "").lower()
            port = sp.port or (443 if sp.scheme.lower() == "https" else 80)
        else:
            if ":" in raw:
                h_part, p_part = raw.rsplit(":", 1)
                host = h_part.strip("[]").lower()
                try:
                    port = int(p_part)
                except ValueError:
                    port = -1
            else:
                host = raw.lower()
                port = 443

        cfg = self.state.allowlist_cfg
        allowed_ports = set(cfg.get("allowed_ports") or [443])
        allowed_domains = {d.lower() for d in (cfg.get("allowed_domains") or [])}

        if not cfg.get("allow_ip_literals", False):
            try:
                ipaddress.ip_address(host)
                with self.state.lock:
                    self.state.metrics["door3_proxy_denied"] += 1
                self.state.record_event("door3", "DENY", f"Blocked raw IP literal {host}:{port}")
                return False, "RAW_IP_LITERAL_DENIED"
            except ValueError:
                pass

        if port not in allowed_ports:
            with self.state.lock:
                self.state.metrics["door3_proxy_denied"] += 1
            self.state.record_event("door3", "DENY", f"Blocked non-443 port {host}:{port}")
            return False, "PORT_NOT_ALLOWED"

        if host not in allowed_domains:
            with self.state.lock:
                self.state.metrics["door3_proxy_denied"] += 1
            self.state.record_event("door3", "DENY", f"Blocked unlisted domain {host}:{port}")
            return False, "SEALED_PROXY_DOMAIN_DENIED"

        with self.state.lock:
            self.state.metrics["door3_proxy_allowed"] += 1
        self.state.record_event("door3", "ALLOW", f"Permitted allowlisted HTTPS domain {host}:{port}")
        return True, "ALLOWED"


# ---------------------------------------------------------------------------
# Module D (:18800/ui): Dark-Lab (#070a10) Keys & Switches Loopback Console
# ---------------------------------------------------------------------------
CONSOLE_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Sealed Agent Hub · Keys &amp; Switches Console | FreeholdLabs</title>
<style>
  :root {
    --bg: #070a10;
    --panel: #0d131f;
    --panel-hi: #11192a;
    --border: #1e293b;
    --cyan: #38bdf8;
    --green: #22c55e;
    --red: #ef4444;
    --amber: #f59e0b;
    --text: #f8fafc;
    --muted: #94a3b8;
    --dim: #64748b;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--text);
    font-family: 'Geist', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    padding: 24px 18px 48px; line-height: 1.5;
  }
  .mono { font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace; }
  .wrap { max-width: 1220px; margin: 0 auto; }
  header {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start;
    gap: 14px; padding-bottom: 16px; border-bottom: 1px solid var(--border);
  }
  .eyebrow { color: var(--cyan); font-size: 11px; font-weight: 700; letter-spacing: 0.12em; text-transform: uppercase; }
  h1 { margin: 4px 0 6px; font-size: 23px; font-weight: 800; letter-spacing: -0.02em; }
  .sub { margin: 0; color: var(--muted); font-size: 13px; max-width: 740px; }
  .doors { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-top: 16px; }
  @media (max-width: 880px) { .doors { grid-template-columns: 1fr; } }
  .card {
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 15px;
  }
  .card-title { font-size: 11.5px; font-weight: 800; letter-spacing: 0.07em; text-transform: uppercase; color: var(--cyan); margin-bottom: 8px; display: flex; justify-content: space-between; }
  .stat-row { display: flex; justify-content: space-between; font-size: 12.5px; padding: 4px 0; color: #cbd5e1; }
  .grid2 { display: grid; grid-template-columns: 1fr 1.2fr; gap: 14px; margin-top: 14px; }
  @media (max-width: 880px) { .grid2 { grid-template-columns: 1fr; } }
  .sw-row {
    display: flex; justify-content: space-between; align-items: center; gap: 10px;
    padding: 9px 11px; background: #060911; border: 1px solid var(--border); border-radius: 9px; margin-bottom: 8px;
  }
  button {
    background: var(--panel-hi); color: var(--text); border: 1px solid var(--border);
    border-radius: 7px; padding: 6px 11px; font-size: 12px; font-weight: 700; cursor: pointer;
  }
  button:hover { border-color: var(--cyan); }
  button.on-green { background: rgba(34, 197, 94, 0.15); border-color: var(--green); color: var(--green); }
  button.on-red { background: rgba(239, 68, 68, 0.17); border-color: var(--red); color: #fca5a5; }
  .ask-item {
    background: #060911; border: 1px solid rgba(245, 158, 11, 0.45); border-radius: 9px;
    padding: 10px 12px; margin-bottom: 8px; font-size: 12px;
  }
  .log-box {
    background: #05080e; border: 1px solid var(--border); border-radius: 9px;
    padding: 11px; font-size: 11.5px; max-height: 230px; overflow-y: auto; color: #cbd5e1;
  }
  footer {
    margin-top: 26px; padding-top: 14px; border-top: 1px solid var(--border);
    font-size: 12px; color: var(--dim); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 10px;
  }
  footer a { color: var(--cyan); text-decoration: none; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <div class="eyebrow">FreeholdLabs · Sealed Agent Hub v0.1.0-alpha · Host Loopback Console</div>
      <h1>Keys &amp; Switches · 3-Door Zero-Trust Agent Appliance</h1>
      <p class="sub">Mount-free VM isolation + default-deny nftables egress. Provider keys remain strictly in host RAM (0 bytes inside agent VM) with Seen-First URL provenance and secondary-model screening.</p>
    </div>
    <div>
      <button id="resetTaintBtn" class="mono">Reset Session Taint</button>
    </div>
  </header>

  <section class="doors">
    <div class="card">
      <div class="card-title"><span>Door 1 · Key Forwarder</span><span class="mono">:18801</span></div>
      <div class="stat-row"><span>Host Primary Key</span><span class="mono" id="kPrimary">MASKED</span></div>
      <div class="stat-row"><span>VM Key Exposure</span><span class="mono" style="color:var(--green)">0 BYTES</span></div>
      <div class="stat-row"><span>Primary / Local Fallback</span><span class="mono" id="mDoor1">0 / 0</span></div>
    </div>
    <div class="card">
      <div class="card-title"><span>Door 2 · Seen-First MCP</span><span class="mono">:18802</span></div>
      <div class="stat-row"><span>Session Taint State</span><span class="mono" id="sTaint">CLEAN</span></div>
      <div class="stat-row"><span>Seeds / Extracted Links</span><span class="mono" id="mLedger">0 / 0</span></div>
      <div class="stat-row"><span>Allowed / Exfil Blocked</span><span class="mono" id="mDoor2">0 / 0</span></div>
    </div>
    <div class="card">
      <div class="card-title"><span>Door 3 · Allowlist Proxy</span><span class="mono">:18803</span></div>
      <div class="stat-row"><span>Pinned HTTPS Domains</span><span class="mono" id="mDomains">0</span></div>
      <div class="stat-row"><span>Allowed Ports</span><span class="mono">TCP 443 ONLY</span></div>
      <div class="stat-row"><span>Permitted / Denied</span><span class="mono" id="mDoor3">0 / 0</span></div>
    </div>
  </section>

  <section class="grid2">
    <div class="card">
      <div class="card-title"><span>Runtime Policy Switches</span><span class="mono">127.0.0.1 ONLY</span></div>
      <div class="sw-row">
        <div><strong>Force Local-Only Fallback</strong><div style="font-size:11.5px;color:var(--muted)">Bypass external LLM APIs; route all completions to local engine</div></div>
        <button id="swLocal" class="mono">OFF</button>
      </div>
      <div class="sw-row">
        <div><strong>Strict Seen-First Provenance</strong><div style="font-size:11.5px;color:var(--muted)">Block unseen or query-mutated URLs once untrusted data enters context</div></div>
        <button id="swSeen" class="mono on-green">ON</button>
      </div>
      <div class="sw-row">
        <div><strong>Secondary-Model Auto-Screener</strong><div style="font-size:11.5px;color:var(--muted)">Stateless secondary model &amp; heuristic check before outbound execution</div></div>
        <button id="swScreen" class="mono on-green">ON</button>
      </div>
      <div class="sw-row">
        <div><strong>Emergency Egress Freeze</strong><div style="font-size:11.5px;color:var(--muted)">Hard-cut all external web reads, proxy tunnels, and cloud LLM egress</div></div>
        <button id="swFreeze" class="mono">OFF</button>
      </div>
    </div>

    <div class="card">
      <div class="card-title"><span>Outbound Ask Approval Queue</span><span class="mono" id="askCount">0 PENDING</span></div>
      <div id="askBox" class="mono" style="font-size:12px;color:var(--muted);margin-bottom:12px;">No pending outbound Ask requests.</div>
      <div class="card-title" style="margin-top:10px;"><span>Live 3-Door Security Audit Log</span><span class="mono">REDACTED</span></div>
      <div id="eventLog" class="log-box mono">Waiting for appliance traffic…</div>
    </div>
  </section>

  <footer>
    <div><a href="https://github.com/FreeholdLabs/sealed-agent-hub" target="_blank" rel="noopener">FreeholdLabs/sealed-agent-hub</a> · Clean-Room Zero-Trust Agent Appliance · MIT Licence</div>
    <div>Enterprise air-gap attestation &amp; sovereign enclave deployment: <a href="https://freeholdlabs.org/advisory" target="_blank" rel="noopener">freeholdlabs.org/advisory</a> · <code>advisory@freeholdlabs.org</code></div>
  </footer>
</div>

<script>
let stateSnap = null;

function esc(s) {
  return String(s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function render(st) {
  stateSnap = st;
  const kr = st.host_keyring || {};
  const sw = st.switches || {};
  const pr = st.provenance || {};
  const m = st.metrics || {};

  document.getElementById("kPrimary").textContent = kr.primary_key_configured ? "SET (HOST-ONLY)" : "UNSET (LOCAL)";
  document.getElementById("mDoor1").textContent = `${m.door1_primary_ok || 0} / ${m.door1_local_fallback || 0}`;

  const tEl = document.getElementById("sTaint");
  tEl.textContent = pr.session_tainted ? "TAINTED (EXTERNAL)" : "CLEAN";
  tEl.style.color = pr.session_tainted ? "var(--amber)" : "var(--green)";
  document.getElementById("mLedger").textContent = `${pr.trusted_user_seeds || 0} / ${pr.gateway_extracted_links || 0}`;
  document.getElementById("mDoor2").textContent = `${m.door2_allowed_reads || 0} / ${m.door2_blocked_exfil || 0}`;
  document.getElementById("mDomains").textContent = (pr.allowlisted_domains || []).length;
  document.getElementById("mDoor3").textContent = `${m.door3_proxy_allowed || 0} / ${m.door3_proxy_denied || 0}`;

  const bindSw = (id, val, danger) => {
    const b = document.getElementById(id);
    b.textContent = val ? "ON" : "OFF";
    b.className = "mono " + (val ? (danger ? "on-red" : "on-green") : "");
  };
  bindSw("swLocal", sw.force_local_only, false);
  bindSw("swSeen", sw.strict_seen_first, false);
  bindSw("swScreen", sw.secondary_screener_enabled, false);
  bindSw("swFreeze", sw.egress_frozen, true);

  const pending = (st.ask_queue || []).filter(x => x.status === "PENDING");
  document.getElementById("askCount").textContent = `${pending.length} PENDING`;
  document.getElementById("askBox").innerHTML = pending.length
    ? pending.map(item => `
      <div class="ask-item">
        <div><strong style="color:var(--amber)">${esc(item.ask_id)}</strong> · ${esc(item.tool)} · <span style="color:var(--cyan)">${esc(item.provenance)}</span></div>
        <div style="color:#cbd5e1;margin:4px 0;">${esc(JSON.stringify(item.arguments))}</div>
        <div style="color:var(--muted);margin-bottom:7px;">${esc(item.reason)}</div>
        <button class="mono on-green" onclick="resolveAsk('${esc(item.ask_id)}','APPROVE')">[Approve Once]</button>
        <button class="mono on-red" onclick="resolveAsk('${esc(item.ask_id)}','DENY')">[Deny]</button>
      </div>`).join("")
    : "No pending outbound Ask requests.";

  const evs = (st.recent_events || []).slice().reverse();
  document.getElementById("eventLog").innerHTML = evs.length
    ? evs.map(e => `<div><span style="color:var(--dim)">${esc(e.timestamp_utc)}</span> [<strong style="color:${e.verdict==='DENY'?'var(--red)':(e.verdict==='ASK'?'var(--amber)':'var(--green)')}">${esc(e.door)}:${esc(e.verdict)}</strong>] ${esc(e.detail)}</div>`).join("")
    : "Waiting for appliance traffic…";
}

async function refresh() {
  if (location.protocol !== "http:" && location.protocol !== "https:") return;
  try {
    const r = await fetch("/api/status");
    if (r.ok) render(await r.json());
  } catch (_e) {}
}

async function toggleSwitch(field) {
  if (!stateSnap) return;
  const body = {};
  body[field] = !stateSnap.switches[field];
  const r = await fetch("/api/switches", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
  if (r.ok) render(await r.json());
}

async function resolveAsk(askId, action) {
  const r = await fetch("/api/ask/resolve", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({ask_id: askId, action})});
  if (r.ok) refresh();
}

document.getElementById("swLocal").onclick = () => toggleSwitch("force_local_only");
document.getElementById("swSeen").onclick = () => toggleSwitch("strict_seen_first");
document.getElementById("swScreen").onclick = () => toggleSwitch("secondary_screener_enabled");
document.getElementById("swFreeze").onclick = () => toggleSwitch("egress_frozen");
document.getElementById("resetTaintBtn").onclick = async () => {
  const r = await fetch("/api/switches", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({reset_taint: true})});
  if (r.ok) render(await r.json());
};

refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>
"""


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_door1_handler(forwarder: ModelKeyForwarder):
    class Door1Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args) -> None:
            return

        def _dispatch(self, method: str) -> None:
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length) if length > 0 else None
            path = urllib.parse.urlsplit(self.path).path
            sub = path[3:] if path.startswith("/v1") else path
            code, hdrs, payload = forwarder.forward_request(method, sub, body, self.headers.get("Authorization"))
            self.send_response(code)
            for hk, hv in hdrs.items():
                self.send_header(hk, hv)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

    return Door1Handler


def make_door2_handler(gateway: ProvenanceGateway):
    class Door2Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args) -> None:
            return

        def do_POST(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            length = int(self.headers.get("Content-Length", "0") or "0")
            data = json.loads(self.rfile.read(length).decode("utf-8") if length > 0 else "{}")

            if path == "/seed":
                try:
                    res = gateway.register_user_seed(str(data.get("url") or ""))
                    code = 200
                except ValueError as exc:
                    res = {"status": "DENIED", "reason": str(exc)}
                    code = 400
                raw = json.dumps(res).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if path == "/read":
                res = gateway.web_read(str(data.get("url") or ""), str(data.get("method") or "GET"), data.get("approved_ask_id"))
                code = 200 if res["status"] == "ALLOWED" else (202 if res["status"] == "ASK_PENDING" else 403)
                raw = json.dumps(res).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if path.startswith("/mcp"):
                resp = gateway.handle_mcp_rpc(data)
                if resp is None:
                    self.send_response(202)
                    self.end_headers()
                    return
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            self.send_error(404, "Not found")

    return Door2Handler


def make_door3_handler(policy: AllowlistProxyPolicy, enable_tunnel: bool = False):
    class Door3Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args) -> None:
            return

        def do_CONNECT(self) -> None:
            ok, code = policy.authorise_target(self.path)
            if not ok:
                payload = json.dumps({"status": "DENIED", "code": code, "target": self.path}).encode("utf-8")
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if not enable_tunnel:
                self.send_response(200, "Connection Established (Policy Dry-Verified)")
                self.end_headers()
                return

            host, port_s = self.path.rsplit(":", 1)
            try:
                upstream = socket.create_connection((host, int(port_s)), timeout=10.0)
            except Exception as exc:
                self.send_error(502, f"Upstream connect error: {exc}")
                return
            self.send_response(200, "Connection Established")
            self.end_headers()
            upstream.close()

        def do_GET(self) -> None:
            ok, code = policy.authorise_target(self.path)
            status = 200 if ok else 403
            payload = json.dumps({"status": "ALLOWED" if ok else "DENIED", "code": code, "target": self.path}).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    return Door3Handler


def make_console_handler(state: ApplianceState, gateway: ProvenanceGateway):
    class ConsoleHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args) -> None:
            return

        def do_GET(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            if path in ("/", "/ui"):
                raw = CONSOLE_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if path == "/api/status":
                raw = json.dumps(state.public_status(), ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_error(404, "Not found")

        def do_POST(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            length = int(self.headers.get("Content-Length", "0") or "0")
            data = json.loads(self.rfile.read(length).decode("utf-8") if length > 0 else "{}")

            if path == "/api/switches":
                with state.lock:
                    for field in ("force_local_only", "strict_seen_first", "secondary_screener_enabled", "egress_frozen"):
                        if field in data:
                            setattr(state, field, bool(data[field]))
                    if data.get("reset_taint"):
                        state.session_tainted = False
                state.record_event("console", "SWITCH", f"Updated switches: {list(data.keys())}")
                raw = json.dumps(state.public_status()).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if path == "/api/ask/resolve":
                try:
                    resolved = gateway.resolve_ask(str(data.get("ask_id") or ""), str(data.get("action") or ""))
                    raw = json.dumps({"ok": True, "item": resolved}).encode("utf-8")
                    code = 200
                except (KeyError, ValueError) as exc:
                    raw = json.dumps({"ok": False, "error": str(exc)}).encode("utf-8")
                    code = 400
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            self.send_error(404, "Not found")

    return ConsoleHandler


def main() -> int:
    repo_root = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description="Sealed Agent Hub — 3-Door Zero-Trust Local Multi-Agent Host Appliance.")
    ap.add_argument("--audit-recipes", action="store_true", help="Verify mount-free Lima/QEMU & 3-door nftables recipes and exit")
    ap.add_argument("--export-console-html", default=None, help="Write standalone Dark-Lab Keys & Switches HTML preview and exit")
    ap.add_argument("--host", default="127.0.0.1", help="Loopback bind address (default 127.0.0.1)")
    ap.add_argument("--console-port", type=int, default=18800, help="Keys & Switches console port (default 18800)")
    ap.add_argument("--door1-port", type=int, default=18801, help="Door 1 Key Forwarder port (default 18801)")
    ap.add_argument("--door2-port", type=int, default=18802, help="Door 2 Provenance MCP Gateway port (default 18802)")
    ap.add_argument("--door3-port", type=int, default=18803, help="Door 3 Allowlisted HTTPS Proxy port (default 18803)")
    ap.add_argument("--primary-llm", default="https://api.upstream-llm.example/v1", help="Primary OpenAI-compatible upstream URL")
    ap.add_argument("--local-llm", default="http://127.0.0.1:8080/v1", help="Local fallback OpenAI-compatible URL")
    args = ap.parse_args()

    if args.audit_recipes:
        res = verify_appliance_recipes(repo_root)
        print(json.dumps(res, indent=2))
        return 0 if res["verdict"] == "PASS" else 1

    if args.export_console_html:
        with open(args.export_console_html, "w", encoding="utf-8") as fh:
            fh.write(CONSOLE_HTML)
        print(f"Exported Keys & Switches Console HTML -> {args.export_console_html}")
        return 0

    state = ApplianceState(repo_root=repo_root, primary_llm_url=args.primary_llm, local_llm_url=args.local_llm)
    forwarder = ModelKeyForwarder(state=state)
    gateway = ProvenanceGateway(state=state)
    proxy_policy = AllowlistProxyPolicy(state=state)

    servers = [
        ThreadedHTTPServer((args.host, args.console_port), make_console_handler(state, gateway)),
        ThreadedHTTPServer((args.host, args.door1_port), make_door1_handler(forwarder)),
        ThreadedHTTPServer((args.host, args.door2_port), make_door2_handler(gateway)),
        ThreadedHTTPServer((args.host, args.door3_port), make_door3_handler(proxy_policy, enable_tunnel=True)),
    ]

    for srv in servers:
        threading.Thread(target=srv.serve_forever, daemon=True).start()

    sys.stderr.write(
        f"{APP_NAME} v{VERSION} running on {args.host}\n"
        f"  Keys & Switches Console : http://{args.host}:{args.console_port}/ui\n"
        f"  Door 1 Key Forwarder    : http://{args.host}:{args.door1_port}/v1\n"
        f"  Door 2 Provenance MCP   : http://{args.host}:{args.door2_port}/mcp\n"
        f"  Door 3 Allowlist Proxy  : http://{args.host}:{args.door3_port}\n"
    )
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        for srv in servers:
            srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
