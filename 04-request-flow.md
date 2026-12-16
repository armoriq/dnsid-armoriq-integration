# 4. One tool call, step by step

The example: Example University's course assistant (`course-assistant.university.example`, accountable entity
`university.example`) asks for the assignments of a course.

| # | Who | Does what | Why this step exists |
|---|---|---|---|
| 1 | Agent | Plans the call: tool `list_assignments`, course `CS-101` | The model decided what it needs |
| 2 | Agent → ArmorIQ | "May I run `list_assignments` with these arguments?" | ArmorIQ is the decision point for every tool call |
| 3 | ArmorIQ | Finds the agent's bound DNSid identity and reads its status (cached up to 15 s) | An identity can be revoked at any time, outside ArmorIQ |
| 4 | ArmorIQ | `ACTIVE`, so it evaluates the organization's policies; anything else blocks here | Identity first, then policy: a revoked agent never reaches the policy step |
| 5 | ArmorIQ → Agent | Allow (or block with a reason the agent can show the user) | The agent only goes ahead on an allow |
| 6 | Agent | Signs the HTTP request: method, host, full URL, body hash, time, expiry, nonce, tag | So the tool server can prove who sent it and that nothing changed |
| 7 | Agent → Tool server | Sends the signed request (`Signature-Input`, `Signature`, `Content-Digest` headers) | The tool server is a separate party with its own rules |
| 8 | Tool server | Verifies: signature valid, not expired, nonce unseen; identity record, keys and log valid; status `ACTIVE`; accountable entity on its trusted list | It does not need to trust ArmorIQ or the network to know who is calling |
| 9 | Tool server | Runs the tool for the verified caller, or returns 401 | Fails closed: any doubt is a refusal |

## What the headers look like
`samples/dnsid_signing.py` produces headers of this shape (values shortened):
```
Content-Digest:  sha-256=:RBNvo1Wz...=:
Signature-Input: sig1=("@method" "@authority" "@target-uri" "content-digest");keyid="course-assistant.university.example#<key id>";alg="ed25519";created=1797405978;expires=1797406278;nonce="MpwmHCu7...";tag="armoriq-mcp-v1"
Signature:       sig1=:NxQuM5MF...==:
```
The `keyid` names the identity (`<domain>#<key id>`), which is how the tool server knows where to look it up.

## What is refused, and with which library code
Measured with `samples/demo_offline.py` and the live `check_identity.py`:

| Request | Tool server answer | Reason in the server log |
|---|---|---|
| Valid, trusted, ACTIVE | 200 | `verified POST /mcp caller=... entity=... status=ACTIVE` |
| No signature | 401 | `SIGNATURE_INVALID missing Signature or Signature-Input headers` |
| Same signed request sent twice | 401 | `replayed signature` |
| Body changed after signing | 401 | `SIGNATURE_INVALID Content-Digest does not match content` |
| Signed by an organization not on the trusted list | 401 | `COUNTERPARTY_NOT_ACCEPTED ... not in the configured allowlist` |
| Identity revoked | 401 | `STATUS_NOT_ACTIVE identity is not ACTIVE: REVOKED` |

The client always gets `{"error": "unauthorized"}`. The detail stays in the server log, so a caller cannot probe the
server's trust rules.
