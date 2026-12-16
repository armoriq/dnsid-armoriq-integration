# 1. Overview

**In one line: DNSid proves who an AI agent is; ArmorIQ decides what it may do; one revoke at DNSid stops the agent everywhere.**

## The problem
An AI agent calls tools: it reads course records, sends emails, exports data. Two questions come up on every call:

1. **Who is this agent, and which organization answers for it?** A tool server that receives a request needs proof, not
   a name in a header that anyone could type.
2. **Is this agent allowed to do this, right now?** A real identity does not mean every action is allowed.

DNSid answers the first question. ArmorIQ answers the second. Each one works without the other, and together they
give a property neither has alone: when the accountable organization revokes the agent's identity at DNSid, the
agent is stopped at every place that checks, including places ArmorIQ never sees.

## The parts
| Part | Who runs it | What it does in this integration |
|---|---|---|
| DNSid identity | The accountable organization, issued on Known's platform | A public DNS record (`_dnsid.<agent name>`) that names the accountable organization (`gi`), the agent's keys, a transparency-log entry and a live status URL (`su`) |
| The agent | The organization | Signs every outgoing tool request with its identity key (RFC 9421 HTTP Message Signatures) |
| ArmorIQ | ArmorIQ | Runtime authorization. Before each tool call it checks the agent's DNSid status, then applies the organization's policies |
| Tool server | Whoever offers the tool | Checks each request's signature and identity by itself, against its own list of trusted organizations |

## What the demos showed
Two recorded demos (December 2026):
- **On Known's practice kit (local):** an agent was given a DNSid identity in ArmorIQ; its signed calls went through;
  a policy still blocked a student-records export; unsigned, replayed, altered and untrusted requests were refused;
  after a revoke at DNSid, both ArmorIQ and the tool server refused the agent; the audit log recorded each decision.
- **With a real identity from Known's partner sandbox (partners.dnsid.ai):** the same flow, with the revoke clicked in
  Known's portal. Known's public status page showed `REVOKED` about 53 s after the click; ArmorIQ then blocked the
  agent (`dnsid_not_active`) and the tool server returned 401.

## What is in this package
| File | What it is for |
|---|---|
| `02-architecture.md` | The four touchpoints and what each side checks |
| `03-setup.md` | How to reproduce: offline, against a real DNSid identity, and the ArmorIQ side |
| `04-request-flow.md` | One tool call, step by step |
| `05-revocation.md` | What happens after a revoke, and how long each step takes |
| `06-demo-flow-and-narration.md` | A scene list and draft narration for the joint demo (university scenario) |
| `07-limits.md` | Known limits, each with the evidence behind it |
| `samples/` | Small, runnable Python samples built only on Known's open-source `dnsid` library |

The samples show the DNSid touchpoints. The tool-server verifier is adapted from the one ArmorIQ used in the demos;
ArmorIQ's platform code (policy engine, dashboard, backend) is not included.
