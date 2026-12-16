# Samples

Small, runnable Python samples for the DNSid touchpoints of the ArmorIQ integration. They use only Known's
open-source [`dnsid`](https://github.com/dnsid-ai/dnsid-py) library (Apache-2.0) plus `httpx`.

| File | What it shows |
|---|---|
| `dnsid_signing.py` | Agent side: build a signer from the standard `DNSID_*` settings and sign a request (RFC 9421) |
| `verifier_middleware.py` | Tool-server side: an ASGI middleware that verifies signature, identity, trusted organization and replay, and fails closed |
| `status_gate.py` | Authorization side: the identity gate (15 s status cache, failures never cached, block unless ACTIVE) |
| `check_identity.py` | Look up and verify any agent identity from public information (live, read-only) |
| `offline_directory.py` | Stand-in for DNS, log and status, so everything runs offline |
| `demo_offline.py` | The whole story in one run |
| `test_samples.py` | 13 offline tests |

## Run
```bash
python3 -m venv .venv && . .venv/bin/activate      # Python 3.11 or newer
pip install -r requirements.txt
python demo_offline.py
python -m pytest -q
python check_identity.py <agent-domain>            # needs a real DNSid identity (Known's sandbox)
```

## Expected output of `python demo_offline.py`
```
== Identity ACTIVE
1 authorization gate                         allowed=True (policy decides next)
2 signed tool call                           HTTP 200 {"result": "3 assignments", "served_to": "course-assistant.university.example"}
    tool server log: rejected POST /mcp: replayed signature from course-assistant.university.example
3 same request sent again (replay)           HTTP 401 {"error": "unauthorized"}
    tool server log: rejected POST /mcp: [SIGNATURE_INVALID] missing Signature or Signature-Input headers
4 no signature                               HTTP 401 {"error": "unauthorized"}
    tool server log: rejected POST /mcp: [SIGNATURE_INVALID] Content-Digest does not match content
5 body changed after signing                 HTTP 401 {"error": "unauthorized"}
    tool server log: rejected POST /mcp: [COUNTERPARTY_NOT_ACCEPTED] counterparty not accepted: governance ID is not in the configured allowlist (gi='othercorp.example')
6 signed by an untrusted company             HTTP 401 {"error": "unauthorized"}
== Identity REVOKED at the identity provider (outside the authorization layer)
7 gate, 5 s later (cached answer)            allowed=True
8 gate, 16 s later (cache expired)           allowed=False reason=dnsid_not_active message='DNSid identity course-assistant.university.example (accountable entity university.example) is REVOKED'
    tool server log: rejected POST /mcp: [STATUS_NOT_ACTIVE] identity is not ACTIVE: REVOKED
9 signed tool call straight to the server    HTTP 401 {"error": "unauthorized"}
== Status cannot be checked
10 gate when the status URL does not answer  allowed=False reason=dnsid_unverifiable
```

## Notes
- **Versions.** `requirements.txt` pins `dnsid==0.27.0`, the version the recorded demos ran. The tests and the live
  check also pass on 0.39.1. From 0.29.0 a signer checks its own publication at start-up; `profile_from_environment()`
  passes the log trust this needs (see `../07-limits.md`, L2).
- **Signing every request of an HTTP client.** The library's `HttpSignatureProfile.create_signed_async_http_client(opts=HttpSigningOptions(tag=...))`
  returns an `httpx.AsyncClient` that signs each request; pass it to your MCP client. It needs a real network
  transport, so it is not exercised by the offline tests here.
- **The tag** `armoriq-mcp-v1` must be the same on signer and verifier.
- **Not production code.** No secrets are included. Keep agent keys out of source control; use a KMS key provider
  in production.
