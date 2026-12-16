# 5. Revocation: one revoke, every checkpoint

**Why this matters:** the accountable organization can stop its agent in one place, at DNSid, without logging in to
ArmorIQ or to any tool server, and every party that checks the identity stops trusting the agent.

## What happens
| # | Where | What changes | Source |
|---|---|---|---|
| 1 | Known's portal (or the dnsid CLI) | The organization revokes the identity | Known |
| 2 | DNSid status URL (`su=`) | Serves `{"state":"REVOKED"}` | Known's docs, "Status & freshness" |
| 3 | DNSid key URL (`ku=`) | Returns `410 Gone` instead of the key | Known's docs, "Status & freshness" |
| 4 | Transparency log | Records a signed revocation event, verifiable forever | Known's docs, "Status & freshness" |
| 5 | ArmorIQ | Next status read sees `REVOKED`: every tool call is blocked with `dnsid_not_active`; the dashboard shows the identity red; each block is in the audit log | ArmorIQ |
| 6 | Tool server | Next verification fails with `STATUS_NOT_ACTIVE`: 401 | `dnsid` library |

ArmorIQ does not need to be told. It learns of the revoke from the same public status URL as everyone else.

## How long it takes
Three caches sit between the click and a refusal:

| Cache | Length | Evidence |
|---|---|---|
| Known's status page (partner sandbox) | up to 60 s | The status URL answers `cache-control: public, max-age=60` (checked 2026-12-16) |
| ArmorIQ's identity gate | up to 15 s | ArmorIQ's status cache; failures are never cached |
| `dnsid` library on the tool server | none by default | `VerificationConfig.status_check_interval` defaults to 0 |

Measured on Known's partner sandbox:
| Run | Revoke at Known | Public status first showed `REVOKED` | ArmorIQ and tool server |
|---|---|---|---|
| 2026-12-09 | 13:53:28 UTC (state change time) | 13:53:47 UTC, about 19 s later (polled every 3 s) | Next call at 13:53:56 UTC: ArmorIQ `dnsid_not_active`, tool server 401 |
| 2026-12-11 (recorded demo) | about 09:10:37 IST (portal click) | 09:11:30.9 IST, about 53 s later | ArmorIQ `dnsid_not_active`, tool server 401 |

So, in these runs, the agent was stopped well within the 60 s status cache, plus up to 15 s at ArmorIQ.

## After a revoke
- The identity's state is terminal; it cannot be reactivated. Known's docs say the domain can be reused for a new
  identity (fresh keys, fresh lifecycle) unless it is blocked for policy violations.
- In ArmorIQ the binding stays, so the agent remains blocked until an admin unbinds it (and, if wanted, binds a new
  identity). Unbinding is recorded as a warning in the activity log, because it removes a check.

## If the status URL cannot be reached
Both sides fail closed. ArmorIQ blocks with `dnsid_unverifiable`; the tool server returns 401
(`STATUS_UNAVAILABLE`). An outage can stop an agent, but never lets a revoked one through.
