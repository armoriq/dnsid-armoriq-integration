# 7. Known limits, with evidence

Each limit below was checked, and the evidence says how. Dates are December 2026.

## Library versions
**L1. Partner-sandbox identities need `dnsid` 0.27.0 or newer.**
0.27.0 added "the partner log to the managed verification catalog" (dnsid-py CHANGELOG, 0.27.0, #34). On 0.26.0,
verifying a sandbox identity fails: with managed log trust, `C2spTlogParseError: unknown DNSid managed trust
selector` (tested 2026-12-16 with `samples/check_identity.py`); without it, `LOG_ERROR NoopLogReader does not
support verify_bilateral_binding` (ArmorIQ test, 2026-12-08). On 0.27.0 and 0.39.1 the same identity verifies. Verifiers must also pass the managed log roots in code
(`create_dnsid_managed_verification_registry()`); there is no environment setting for them.
`samples/verifier_middleware.build_resolver()` does this.

**L2. From `dnsid` 0.29.0, a signer checks its own publication when it starts, and needs log trust to do so.**
Tested on 2026-12-16 with a made-up key loaded from a key folder (`DNSID_CONFIG_DIR`) and a real sandbox identity's
public settings:

| dnsid | No log trust | With managed log trust |
|---|---|---|
| 0.27.0, 0.28.0 | starts (no start-up check) | starts |
| 0.29.0, 0.30.0, 0.34.0, 0.37.0, 0.38.0, 0.39.1 | refused: `LOG_ERROR NoopLogReader does not support verify_bilateral_binding` | (0.38.0, 0.39.1 tested) refused: `configured signer does not match local publication`, which is correct for a made-up key |

The 0.29.0 changelog entry is "Align SDK signer bindings and rotation recovery with design (#59)". A signer built
with the key passed in code (not from a key folder) did not run this check on 0.39.1. So on current versions, build
signers with managed log trust, as `samples/dnsid_signing.profile_from_environment()` does. Not tested: a real
key on 0.29.0 or newer (we did not load a real key for this test).

**L3. Agent-side signing.** For the agent side, use `samples/dnsid_signing.py`: it builds the signer with the
log trust that current `dnsid` versions need (L2).

## Revocation timing
**L4. Known's sandbox status page is cached for up to 60 s.**
`GET https://partners.dnsid.ai/v1/status/<agent>` answers `cache-control: public, max-age=60` (checked 2026-12-16).
Measured revoke-to-visible times: about 19 s and 53 s (see `05-revocation.md`).

**L5. ArmorIQ caches status for 15 s; the library caches none by default.**
ArmorIQ re-reads the status URL at most every 15 s per identity, and never caches a failed lookup. The `dnsid`
library's `VerificationConfig.status_check_interval` defaults to 0.

**L6. Checkers poll the status URL.** In this integration ArmorIQ and the tool server learn of a revoke by reading
the identity's status URL; nothing is pushed to them.

## Tool-server verification
**L7. Replay protection is the receiver's job.**
The library checks the signature's creation time and expiry (defaults: 300 s maximum age, 5 s clock skew,
`HttpMessageSignatureConfig`) but does not track nonces. The sample's `ReplayGuard` keeps them in memory, so run one
instance, or move it to a shared store (for example Redis `SET NX EX`) before running several.

**L8. Clocks must be in sync** within the 5 s skew, or fresh signatures are refused as "created in the future".

**L9. The verifier must know its public `https` address.** The signature covers the host and full URL the caller
used. Behind a proxy or load balancer the server sees another address, so the middleware rebuilds the request with
`public_url`. Signing is `https` only.

**L10. Local key files are for testing.** The library warns: "Local file keys are unsuitable for production;
configure keySource.provider with a cloud provider and keyRef". The library ships AWS KMS and Google Cloud KMS key
providers.

## ArmorIQ side
**L11. Binding requires the accountable organization's domain to be verified in the ArmorIQ organization**, and the
identity to be ACTIVE and verified by Known's registry (see `02-architecture.md`).

**L12. Practice-kit identities (`.test`) are for local testing.** A normal ArmorIQ organization binds identities on
Known's sandbox or production platform, not practice-kit names.

**L13. DNSid checks in ArmorIQ are available on request.** Contact ArmorIQ for an organization with DNSid enabled.

## Platform
**L14. partners.dnsid.ai is Known's partner sandbox.** Its use is governed by Known's terms; production use depends
on Known's production platform.

**L15. A revoked identity is final.** Known's docs: the state is terminal; the domain can be reused for a new
identity (fresh keys, fresh lifecycle) unless blocked for policy violations.
