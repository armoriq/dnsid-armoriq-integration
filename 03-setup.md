# 3. Setup: how to reproduce

There are three levels. Each one adds a real piece; use whichever fits.

| Level | Needs | Shows |
|---|---|---|
| A. Offline | Python 3.11+ | Signing, verification, replay/tamper/untrusted refusals, the identity gate, revoke behaviour |
| B. Real identity | A DNSid identity from Known (sandbox or practice kit) | The same, against real DNS, logs and status |
| C. With ArmorIQ | An ArmorIQ organization with DNSid enabled (contact ArmorIQ) | Binding in the dashboard, policy decisions, the audit log |

## A. Offline (5 minutes)
**Why:** proves the mechanics with nothing outside your laptop. Keys and signatures are real; only the internet
lookups are stood in.

```bash
cd samples
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python demo_offline.py          # the full story, ten cases, printed one per line
python -m pytest -q             # 13 tests
```
Expected output of `demo_offline.py` is in `samples/README.md`.

## B. Against a real DNSid identity
**Why:** shows that any relying party can check an agent with public information only.

1. Issue an agent identity on Known's partner sandbox (partners.dnsid.ai) or Known's practice kit, with your
   organization's domain as the accountable entity.
2. Check it like an independent verifier would (read-only):
   ```bash
   python check_identity.py <agent-domain>
   python check_identity.py <agent-domain> --trust other.example   # refused: not a trusted organization
   ```
   This prints the record (`gi`, `su`, `lr`), the live status with its cache header, and the library's verdict.
   Practice-kit names (`.test`) resolve only through the kit's own DNS, so run this step against a sandbox identity,
   or point the machine's resolver at the kit.
3. Sign requests as that agent: set the identity's settings and use `dnsid_signing.profile_from_environment()`.
   - `DNSID_DOMAIN`, `DNSID_GOVERNANCE_ID`, `DNSID_LOG_REF`, `DNSID_STATUS_URL`: copy from the identity's public
     `_dnsid` record (`check_identity.py` prints them).
   - `DNSID_CONFIG_DIR`: a folder containing `<agent-domain>/private.jwk` (the library also accepts `private.pem`).
     A key downloaded from the portal as a bare JWK can be saved under that name. Keep it private; it is the
     agent's identity.
4. Put `verifier_middleware.DnsidVerifier` in front of any ASGI tool server (for an MCP server built with FastMCP:
   wrap `server.streamable_http_app()`), built with `build_resolver(["<your organization domain>"])` and
   `public_url="https://<the address agents use>"`. The server must be reached over `https` at that address.
5. Revoke the identity in Known's portal and repeat the signed call: the tool server refuses it once the status URL
   shows `REVOKED` (see `05-revocation.md` for timings).

**Version notes** (details and evidence in `07-limits.md`):
- Identities from the partner sandbox need `dnsid` **0.27.0 or newer** to verify.
- From `dnsid` **0.29.0**, a signer checks at start-up that its key matches its own public record, and needs log
  trust configured in code to do so. `profile_from_environment()` already passes it.
- The demos ran on `dnsid` 0.27.0. The samples' tests and the live check also pass on 0.39.1.

## C. With ArmorIQ
**Why:** adds the authorization half: the identity gate, policies and the audit trail.

Contact ArmorIQ for an organization with DNSid enabled. Then:
1. Verify your organization's domain in ArmorIQ, so identities whose accountable entity is that domain can be bound.
2. Register the agent and bind its DNSid name on the agent page (DNSid panel). ArmorIQ runs the checks listed in
   `02-architecture.md` and shows the state (green Active, red after a revoke).
3. Attach a policy to the agent (the demo used one that blocks exporting student records).
4. Run the agent with its DNSid settings: tool calls are checked by ArmorIQ and signed for the tool server
   (`samples/dnsid_signing.py` shows the signing side).
5. Revoke at Known and watch the agent page and the activity log.
