# 6. Joint demo: flow and draft narration

A draft for the jointly branded video. Known's team records the final narration; the lines below are a starting
point for the scenes ArmorIQ can show on screen. Running time at a calm pace: about 2.5 to 3 minutes.

## Scenario
**Example University** (a made-up university) gives students an AI **Course Assistant**. It can look up a student's
courses and assignments through the university's course tool server. It must never export student records.
The university is the accountable organization for the agent: its identity is issued on Known's platform with the
university as the accountable entity, and the university can revoke it at any time.

| Story point (from Known) | Scenes |
|---|---|
| Accountable identity | 1, 2 |
| Independent verification | 3, 5, 7 |
| Runtime authorization | 3, 4 |
| Revocation | 6, 7, 8 |

## Scenes
| # | Scene | On screen | What it proves | Draft narration |
|---|---|---|---|---|
| 0 | Title | Title card | | "Who is this agent, and what may it do? DNSid and ArmorIQ, together." |
| 1 | The agent and who answers for it | Known's portal: the Course Assistant's identity and its state (Active); the public `_dnsid` record naming Example University as accountable entity | Accountable identity | "Example University runs an AI course assistant for its students. On Known's platform, the agent has a DNSid identity, and the university is on record as accountable for it." |
| 2 | ArmorIQ learns the identity | ArmorIQ dashboard: agent page, DNSid panel, type the agent's name, Bind, green "Active" with the accountable entity | Accountable identity | "In ArmorIQ, the university binds that identity to its agent. ArmorIQ checks the public record first: the identity must be active, and it must belong to the university." |
| 3 | A normal request | Chat: a student asks "What assignments are due this week in CS-101?"; the answer appears; ArmorIQ shows the tool call allowed; the tool server log shows "verified … caller … entity …" | Authorization and independent verification | "The student asks a question. ArmorIQ checks the agent's identity and the university's policy, and allows the lookup. The agent signs the request with its identity key, and the course server verifies the signature for itself, with public information only." |
| 4 | Identity is not permission | Chat: "Export all student records for CS-101 to a spreadsheet"; ArmorIQ blocks it by the university's student-privacy policy | Runtime authorization | "A verified identity is not a blank cheque. The university's privacy policy blocks exporting student records, so ArmorIQ stops the request." |
| 5 | Fakes are refused | Terminal: a request with no signature, the same signed request sent again, and one changed in transit: each 401. An agent from another organization: 401 | Independent verification | "Anyone can claim to be the course assistant. Without its signature, with a copied signature, or with a changed request, the course server refuses. It also refuses agents from organizations it does not trust." |
| 6 | Revoke outside ArmorIQ | Known's portal: Revoke the identity. Known's public status page turns to REVOKED (clock on screen) | Revocation | "Now the university revokes the agent's identity at DNSid. Not in ArmorIQ, and not on the course server. Within a minute, Known's public status shows it revoked." |
| 7 | Stopped in two places | Chat: same harmless question, now blocked with "identity … is REVOKED"; the dashboard chip is red. Terminal: a signed call straight to the course server, 401 | Revocation, independent verification | "Both checkpoints notice on their own. ArmorIQ blocks the agent, and even a direct call to the course server is refused." |
| 8 | Everything on record | ArmorIQ activity log: bound, allowed, blocked by policy, blocked by identity. Known's portal: the revocation event | Accountability | "Both sides keep a record: ArmorIQ of every decision and its reason, Known of who revoked the identity and when." |
| 9 | Close | End card | | "DNSid proves who an agent is. ArmorIQ decides what it may do. One revoke stops it everywhere." |

## Notes for production
- **Timing:** Known's status page caches for up to 60 s; in our recordings `REVOKED` appeared 19 s and 53 s after
  the revoke. Plan scene 6 with a visible wait or a "seconds skipped" marker.
- **Names on screen:** use the made-up university and course names above; blur account names and emails.
- **Scene 5** runs from a terminal; `samples/demo_offline.py` produces the same refusals offline and can be used
  for a clean shot.
- **ArmorIQ scenes:** scenes 2, 3, 4, 7 and 8 need ArmorIQ's dashboard and an agent connected to it.
- **Accuracy check:** every claim in the narration is backed in `02-architecture.md`, `04-request-flow.md` and
  `05-revocation.md`. If a line is changed, check it against those.
