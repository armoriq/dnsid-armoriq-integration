# 2. Architecture

```
                 accountable organization (e.g. Example University)
                       │ issues / revokes the agent's identity
                       ▼
             ┌───────────────────────┐   public: DNS record, keys, transparency log, status URL
             │  DNSid (Known)        │◄──────────────────────────────────────────────┐
             └───────────────────────┘                                               │
                  ▲ status lookups (cached 15 s)                                     │ full verification
                  │                                                                  │ on every request
 ┌──────────┐  1. "may I run tool X?" ┌──────────────┐                     ┌─────────┴─────────┐
 │  Agent   │────────────────────────►│   ArmorIQ    │                     │   Tool server     │
 │ (signs)  │◄──── allow / block ─────│ identity gate│                     │ (verifier in front│
 │          │                         │ + policies   │                     │  of the tools)    │
 │          │──────── 2. signed tool request (RFC 9421) ──────────────────►│                   │
 └──────────┘                                                              └───────────────────┘
```

There are four touchpoints. Each one exists for a different reason.

## Touchpoint 1: binding an identity to an agent (ArmorIQ)
**Why:** ArmorIQ must know which DNSid identity belongs to which of its registered agents before it can check that
identity on every call.

An organization's admin binds the identity in the ArmorIQ dashboard (agent page, "DNSid" panel) by typing the
agent's DNSid name. ArmorIQ accepts it only if all of these hold:

| Check | Why it exists |
|---|---|
| The `_dnsid` DNS record exists and parses | No record, no identity |
| The status URL in the record is a public `https` URL | ArmorIQ will call it on every tool call; it must be safe to call |
| The accountable organization (`gi`) is a domain the ArmorIQ organization has verified | Stops one company from binding another company's identity to its own agent |
| Known's registry confirms the record | Independent check of the record, keys and log |
| The identity is `ACTIVE` | A revoked identity can never be bound |

One identity per agent, and one agent per identity. Binding and unbinding are recorded in the organization's
activity log. Only a dashboard user with agent-management rights can unbind: an API key (which an agent might hold)
can bind and read the binding but cannot remove it, so an agent cannot lift its own identity check.

## Touchpoint 2: the identity gate on every call (ArmorIQ)
**Why:** an identity that was valid when it was bound may be revoked later. ArmorIQ re-checks it before every
decision.

When the agent asks ArmorIQ whether it may run a tool, ArmorIQ first reads the bound identity's status URL:
- `ACTIVE`: go on to the organization's policies (which may still block, as the student-records export showed).
- Anything else (for example `REVOKED`): **block** with reason `dnsid_not_active`.
- No usable answer (timeout, error): **block** with reason `dnsid_unverifiable`. ArmorIQ fails closed.

Answers are cached for 15 seconds so a busy agent does not call the status URL on every tool call. Failed lookups
are never cached. The identity gate runs before the policy decision and also blocks when the organization runs
ArmorIQ in "shadow" (monitor-only) mode: a revoked identity never passes. Each block is written to the audit log
with the identity, the accountable organization and the state.

`samples/status_gate.py` shows this logic in about 60 lines.

## Touchpoint 3: signing each request (the agent)
**Why:** the tool server must be able to tell, by itself, which agent sent a request and that nobody changed it.

The agent signs every tool request with its DNSid key using RFC 9421 HTTP Message Signatures, through the `dnsid`
library's `HttpSignatureProfile`. The signature covers the method, the host, the full URL and a SHA-256 hash of the
body (`Content-Digest`), and carries a creation time, an expiry (300 s), a one-time nonce and an application tag
(`armoriq-mcp-v1`). The key never leaves the agent.

In ArmorIQ's SDK this happens inside the MCP client: when the agent's DNSid settings are present, every MCP request
is signed. `samples/dnsid_signing.py` shows the same calls.

## Touchpoint 4: verifying each request (the tool server)
**Why:** the tool server should not have to trust ArmorIQ, or anyone, to know who is calling. It checks for itself.

A small middleware in front of the tool server:
1. Rebuilds the request with the server's public `https` address (the signature covers the address the caller used).
2. Asks the `dnsid` library to verify the signature. The library resolves the signer's DNS record, keys,
   transparency-log evidence and live status, and checks the accountable organization against the server's own
   trusted list (`COUNTERPARTY_NOT_ACCEPTED` if it is not on it).
3. Refuses a signature it has already seen (the library checks freshness; one-time use is the receiver's job).
4. Returns 401 on any failure, including unexpected errors. The reason is logged on the server, not sent back.
5. Passes the verified caller (`domain`, accountable organization, state) to the tool code.

`samples/verifier_middleware.py` is a complete, tested version of this middleware.

## What each side knows
| Question | Answered by | Independent of ArmorIQ? |
|---|---|---|
| Who is this agent, who answers for it? | DNSid record + signature | Yes |
| Is the identity still valid? | DNSid status URL | Yes |
| Does this tool server accept this organization? | The tool server's trusted list | Yes |
| May this agent run this tool with these arguments now? | ArmorIQ policies | No, that is ArmorIQ's job |
