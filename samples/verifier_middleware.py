"""DNSid caller verification for any HTTP tool server (an ASGI middleware).

Adapted from the verifier ArmorIQ ran in front of its demo tool servers.

Put this in front of a tool server (for example an MCP server) and every request must
carry an RFC 9421 HTTP Message Signature from a live DNSid identity whose accountable
company is on the server's own trusted list. Anything else gets 401.

Why each check exists:
- Signature: proves the request came from whoever holds the identity's private key and
  was not changed on the way (method, host, full URL and a hash of the body are signed).
- Identity lookup: the dnsid library resolves the signer's DNS record, keys, transparency
  log and live status. A revoked identity fails here, with no call to ArmorIQ.
- Trusted list: the tool server decides for itself which companies' agents it accepts.
- Replay guard: the library checks freshness (5 minutes by default) but leaves one-time
  use to the receiver, so the middleware remembers each (key, nonce) until it expires.
- Fail closed: any error while checking blocks the request.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from dnsid import DNSidError, HttpMessageSignatureConfig, HttpSignatureProfile
from dnsid.models import HttpRequest, HttpVerificationOptions, SignatureParams

log = logging.getLogger("dnsid-verifier")

# Signer and verifier must agree on this tag. ArmorIQ's SDK signs with this value.
SIGNATURE_TAG = "armoriq-mcp-v1"
MAX_BODY = 1 << 20  # 1 MiB


@dataclass(frozen=True)
class Caller:
    """The verified caller, handed to the tool server's own code."""

    domain: str  # the agent's DNSid name
    governance_id: str  # the accountable company (the record's gi)
    state: str  # ACTIVE at the time of the check


def build_resolver(trusted_entities: list[str], managed_log_trust: bool = True) -> Any:
    """A real dnsid IdentityManager that only accepts the listed accountable companies.

    managed_log_trust=True uses the transparency-log roots bundled with the dnsid library,
    which identities issued on Known's partner sandbox (partners.dnsid.ai) need.
    """
    from dnsid import (
        DnsidConfig,
        IdentityManagerDependencies,
        TrustedEntity,
        VerificationConfig,
        identity_manager_from_environment,
    )

    if not trusted_entities:
        raise ValueError("name at least one accountable company to trust")
    overlay = DnsidConfig(
        verification=VerificationConfig(
            trusted_entities=[TrustedEntity(governance_id=g) for g in trusted_entities]
        )
    )
    deps = None
    if managed_log_trust:
        from dnsid.c2sp_tlog import create_dnsid_managed_verification_registry

        deps = IdentityManagerDependencies(log_registry=create_dnsid_managed_verification_registry())
    return identity_manager_from_environment(overlay=overlay, deps=deps)


class ReplayGuard:
    """Remembers (keyId, nonce) pairs until their signature could no longer be fresh.

    In memory, per process: run one instance, or move this to a shared store
    (for example Redis SET NX EX) before running several replicas.
    """

    def __init__(self, window_seconds: float) -> None:
        self.window = window_seconds
        self.seen: dict[tuple[str, str], float] = {}

    def first_use(self, signature_input: str, domain: str, tag: str) -> bool:
        now = time.time()
        self.seen = {k: exp for k, exp in self.seen.items() if exp > now}
        params = [
            p
            for p in SignatureParams.parse_dictionary(signature_input).values()
            if p.tag == tag and p.key_id.startswith(f"{domain}#")
        ]
        if not params or any(not p.nonce or (p.key_id, p.nonce) in self.seen for p in params):
            return False
        for p in params:
            self.seen[(p.key_id, p.nonce)] = (p.created or now) + self.window
        return True


class DnsidVerifier:
    """ASGI middleware. `resolver` is anything with verify_domain(domain) (see build_resolver)."""

    def __init__(self, app, *, resolver: Any, public_url: str, tag: str = SIGNATURE_TAG) -> None:
        origin = urlsplit(public_url)
        if origin.scheme != "https" or not origin.hostname:
            raise ValueError("public_url must be the https origin callers use, e.g. https://tools.example")
        self.app = app
        # The signature covers the host and URL the CALLER used. Behind a proxy the server
        # sees another host, so the request is rebuilt with the public origin before checking.
        self.authority = origin.netloc
        self.tag = tag
        config = HttpMessageSignatureConfig()
        self.profile = HttpSignatureProfile(resolver=resolver, key_provider=None, domain="", config=config)
        self.replays = ReplayGuard(config.max_age.total_seconds() + config.clock_skew.total_seconds())

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        body = b""
        more = True
        while more:
            message = await receive()
            body += message.get("body", b"")
            more = message.get("more_body", False)
            if len(body) > MAX_BODY:
                return await _reply(send, 413, "request body too large")

        headers = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope["headers"]}
        headers["host"] = self.authority
        path = (scope.get("raw_path") or scope["path"].encode()).decode("latin-1")
        query = scope.get("query_string", b"").decode("latin-1")
        url = f"https://{self.authority}{path}" + (f"?{query}" if query else "")
        request = HttpRequest(method=scope["method"], url=url, headers=headers, body=body or None)

        try:
            verified = await asyncio.to_thread(
                self.profile.verify_signed_http_request, request, HttpVerificationOptions(required_tag=self.tag)
            )
        except DNSidError as err:
            # dnsid error messages carry only observed values (e.g. the caller's gi), never our policy.
            log.warning("rejected %s %s: %s", scope["method"], path, err)
            return await _reply(send, 401, "unauthorized")
        except Exception:
            log.exception("rejected %s %s: verification error", scope["method"], path)
            return await _reply(send, 401, "unauthorized")

        if not self.replays.first_use(headers.get("signature-input", ""), verified.domain, self.tag):
            log.warning("rejected %s %s: replayed signature from %s", scope["method"], path, verified.domain)
            return await _reply(send, 401, "unauthorized")

        caller = Caller(verified.domain, verified.record.gi, str(verified.cached_state()))
        log.info("verified %s %s caller=%s entity=%s status=%s", scope["method"], path, caller.domain, caller.governance_id, caller.state)
        scope = {**scope, "state": {**scope.get("state", {}), "dnsid_caller": caller}}

        delivered = False

        async def replay_body():
            nonlocal delivered
            if delivered:
                return await receive()
            delivered = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, replay_body, send)


def parse_trusted_entities(value: str) -> list[str]:
    """'a.example, B.example.' -> ['a.example', 'b.example'] (trimmed, lowercased, no duplicates)."""
    out: list[str] = []
    for item in value.split(","):
        gi = item.strip().lower().rstrip(".")
        if gi and gi not in out:
            out.append(gi)
    return out


async def _reply(send, status: int, message: str) -> None:
    body = json.dumps({"error": message}).encode()
    await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": body})
