"""A stand-in for DNS, the transparency log and status URLs, so the samples run offline.

The dnsid library lets any object with verify_domain(domain) act as the resolver
("profiles accept IdentityResolver so they can be tested with lightweight doubles").
Signing and signature checks stay real: real keys, real RFC 9421 signatures.
Only "look the identity up on the internet" is replaced, and this stand-in applies the
same rules the real IdentityManager does: unknown name, status not ACTIVE, and
accountable company not on the trusted list all fail with the library's own error codes.
"""

from __future__ import annotations

from types import SimpleNamespace

from dnsid import HttpSignatureProfile, LocalKeyProvider
from dnsid.enums import VerificationCode
from dnsid.exceptions import VerificationError
from dnsid.models import JWKS


class OfflineDirectory:
    def __init__(self, trusted_entities: list[str]) -> None:
        self.trusted = list(trusted_entities)
        self.identities: dict[str, SimpleNamespace] = {}
        self.status_down = False

    def issue(self, domain: str, governance_id: str) -> HttpSignatureProfile:
        """Create an identity with a fresh key; returns the agent's signer."""
        keys = LocalKeyProvider.generate()
        self.identities[domain] = SimpleNamespace(gi=governance_id, keys=keys, state="ACTIVE")
        return HttpSignatureProfile(resolver=None, key_provider=keys, domain=domain)

    def revoke(self, domain: str) -> None:
        self.identities[domain].state = "REVOKED"

    def verify_domain(self, domain: str, peer_cert=None):
        identity = self.identities.get(domain)
        if identity is None:
            raise VerificationError(VerificationCode.DNS_RESOLUTION, f"no DNSid record for {domain}")
        if self.status_down:
            raise VerificationError(VerificationCode.STATUS_UNAVAILABLE, "status endpoint unreachable")
        if identity.state != "ACTIVE":
            raise VerificationError(VerificationCode.STATUS_NOT_ACTIVE, f"identity is not ACTIVE: {identity.state}")
        if identity.gi not in self.trusted:
            raise VerificationError(
                VerificationCode.COUNTERPARTY_NOT_ACCEPTED,
                f"counterparty not accepted: governance ID is not in the configured allowlist (gi={identity.gi!r})",
            )
        return SimpleNamespace(
            domain=domain,
            record=SimpleNamespace(gi=identity.gi),
            jwks=JWKS(keys=[identity.keys.signing_key()]),
            cached_state=lambda: identity.state,
        )
