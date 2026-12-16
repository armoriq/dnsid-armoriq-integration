"""Sign an agent's outgoing HTTP requests with its DNSid identity (RFC 9421).

This is what the agent side does before each tool call: one Signature-Input and one
Signature header per request. The tool server checks them (verifier_middleware.py).

The identity comes from the standard dnsid settings, read by the library itself:
  DNSID_DOMAIN, DNSID_GOVERNANCE_ID, DNSID_LOG_REF, DNSID_STATUS_URL  (from the identity's
  public _dnsid record) and DNSID_CONFIG_DIR (the folder that holds the identity's key).
The key never leaves the agent; only signatures are sent.
"""

from __future__ import annotations

from dnsid import HttpSignatureProfile
from dnsid.models import HttpRequest, HttpSigningOptions

from verifier_middleware import SIGNATURE_TAG


def profile_from_environment(managed_log_trust: bool = True) -> HttpSignatureProfile:
    """Build the signer from the DNSID_* settings.

    managed_log_trust=True: from dnsid 0.29.0 a signer checks, when it starts, that its key
    matches the identity's own public record and log. That check needs log trust; without it
    the library refuses to start with "NoopLogReader does not support verify_bilateral_binding".
    """
    from dnsid import IdentityManagerDependencies, identity_manager_from_environment

    deps = None
    if managed_log_trust:
        from dnsid.c2sp_tlog import create_dnsid_managed_verification_registry

        deps = IdentityManagerDependencies(log_registry=create_dnsid_managed_verification_registry())
    return HttpSignatureProfile.from_identity_manager(identity_manager_from_environment(deps=deps))


def sign(profile: HttpSignatureProfile, method: str, url: str, body: bytes | None = None,
         headers: dict[str, str] | None = None, tag: str = SIGNATURE_TAG) -> dict[str, str]:
    """Return the headers to send: yours plus Content-Digest, Signature-Input and Signature."""
    if not url.startswith("https://"):
        raise ValueError("sign only https URLs: the signature covers the scheme and host")
    request = HttpRequest(method=method, url=url, headers=dict(headers or {}), body=body)
    return dict(profile.create_signed_http_request(request, HttpSigningOptions(tag=tag)).headers)

