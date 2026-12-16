"""The authorization-side identity gate, in miniature.

Before a policy engine decides whether an agent may run a tool, it asks the agent's
DNSid status URL (the record's su=) whether the identity is still ACTIVE:

- ACTIVE            -> go on to the normal policy decision
- anything else     -> block, reason "dnsid_not_active" (for example REVOKED)
- no usable answer  -> block, reason "dnsid_unverifiable" (fail closed)

Answers are cached for a short time (15 s here) so a busy agent does not hit the status
URL on every call. Failed lookups are never cached, so an outage cannot become a pass.
A revoke therefore reaches the gate within the cache time plus whatever cache the
status URL itself serves.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable

import httpx


def fetch_state(status_url: str, timeout: float = 2.0) -> str:
    """GET the status document and return its "state". Raises when there is no usable answer.

    The URL comes from a DNS record someone else controls. Production code should also refuse URLs that
    resolve to private or internal addresses before fetching (server-side request forgery).
    """
    if not status_url.startswith("https://"):
        raise ValueError("status URL must be https")
    response = httpx.get(status_url, headers={"accept": "application/json"}, timeout=timeout, follow_redirects=False)
    if response.status_code != 200:
        raise RuntimeError(f"status endpoint answered {response.status_code}")
    state = response.json().get("state")
    if not isinstance(state, str):
        raise RuntimeError("status document has no state")
    return state


class StatusCache:
    def __init__(self, ttl_seconds: float = 15.0, fetch: Callable[[str], str] = fetch_state,
                 now: Callable[[], float] = time.monotonic) -> None:
        self.ttl, self.fetch, self.now = ttl_seconds, fetch, now
        self.entries: dict[str, tuple[str, float]] = {}

    def state(self, status_url: str) -> str:
        hit = self.entries.get(status_url)
        if hit and self.now() - hit[1] < self.ttl:
            return hit[0]
        state = self.fetch(status_url)  # raises on failure; nothing is stored then
        self.entries[status_url] = (state, self.now())
        return state

    def forget(self, status_url: str) -> None:
        self.entries.pop(status_url, None)


@dataclass(frozen=True)
class GateDecision:
    allowed: bool  # False means "block"; True means "go on to the policy decision"
    reason: str | None
    message: str | None


def check_identity(cache: StatusCache, domain: str, governance_id: str, status_url: str) -> GateDecision:
    try:
        state = cache.state(status_url)
    except Exception:
        return GateDecision(False, "dnsid_unverifiable", f"DNSid identity {domain} cannot be verified right now")
    if state == "ACTIVE":
        return GateDecision(True, None, None)
    return GateDecision(False, "dnsid_not_active",
                        f"DNSid identity {domain} (accountable entity {governance_id}) is {state}")
