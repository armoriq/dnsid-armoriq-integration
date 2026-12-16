"""The whole story, offline, in one run: python demo_offline.py

Cast (all names are made up; .example is reserved for examples by RFC 2606):
- "Example University" (university.example) is the accountable company.
- Its course assistant agent has the DNSid identity course-assistant.university.example.
- A course tool server trusts only agents that Example University is accountable for.
- An agent from another company (agent.othercorp.example) tries the same server.

What runs for real: keys, RFC 9421 signing, signature checks, the verifier middleware and
the status gate. What is stood in: DNS, the log and status URLs (offline_directory.py).
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys

import httpx

from dnsid_signing import sign
from offline_directory import OfflineDirectory
from status_gate import StatusCache, check_identity
from verifier_middleware import DnsidVerifier

TOOL_SERVER = "https://courses.university.example"
AGENT = "course-assistant.university.example"
UNIVERSITY = "university.example"
OUTSIDER = "agent.othercorp.example"
CALL = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "list_assignments", "arguments": {"course_id": "CS-101"}}}).encode()


async def tool_app(scope, receive, send):
    """A toy tool server: it only runs if the verifier let the request through."""
    caller = scope["state"]["dnsid_caller"]
    body = json.dumps({"result": "3 assignments", "served_to": caller.domain}).encode()
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": body})


def line(case: str, outcome: str) -> None:
    print(f"{case:<44} {outcome}")


async def main() -> None:
    logging.basicConfig(level=logging.WARNING, stream=sys.stdout, format="    tool server log: %(message)s")
    directory = OfflineDirectory(trusted_entities=[UNIVERSITY])
    agent = directory.issue(AGENT, UNIVERSITY)
    outsider = directory.issue(OUTSIDER, "othercorp.example")
    server = DnsidVerifier(tool_app, resolver=directory, public_url=TOOL_SERVER)

    # The authorization side (ArmorIQ's role): a status gate with a 15 s cache and a fake clock.
    clock = [0.0]
    gate = StatusCache(ttl_seconds=15, fetch=lambda url: directory.identities[AGENT].state, now=lambda: clock[0])
    status_url = f"https://status.example/v1/status/{AGENT}"

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=server), base_url=TOOL_SERVER) as http:
        async def call(headers: dict[str, str], body: bytes = CALL) -> str:
            r = await http.post("/mcp", headers=headers, content=body)
            return f"HTTP {r.status_code} {r.text}"

        print("== Identity ACTIVE")
        d = check_identity(gate, AGENT, UNIVERSITY, status_url)
        line("1 authorization gate", f"allowed={d.allowed} (policy decides next)")
        signed = sign(agent, "POST", f"{TOOL_SERVER}/mcp", CALL, {"content-type": "application/json"})
        line("2 signed tool call", await call(signed))
        line("3 same request sent again (replay)", await call(signed))
        line("4 no signature", await call({"content-type": "application/json"}))
        tampered = sign(agent, "POST", f"{TOOL_SERVER}/mcp", CALL, {"content-type": "application/json"})
        line("5 body changed after signing", await call(tampered, CALL.replace(b"CS-101", b"CS-999")))
        other = sign(outsider, "POST", f"{TOOL_SERVER}/mcp", CALL, {"content-type": "application/json"})
        line("6 signed by an untrusted company", await call(other))

        print("== Identity REVOKED at the identity provider (outside the authorization layer)")
        directory.revoke(AGENT)
        clock[0] += 5
        d = check_identity(gate, AGENT, UNIVERSITY, status_url)
        line("7 gate, 5 s later (cached answer)", f"allowed={d.allowed}")
        clock[0] += 11
        d = check_identity(gate, AGENT, UNIVERSITY, status_url)
        line("8 gate, 16 s later (cache expired)", f"allowed={d.allowed} reason={d.reason} message={d.message!r}")
        fresh = sign(agent, "POST", f"{TOOL_SERVER}/mcp", CALL, {"content-type": "application/json"})
        line("9 signed tool call straight to the server", await call(fresh))

        print("== Status cannot be checked")
        directory.status_down = True
        down = StatusCache(fetch=lambda url: (_ for _ in ()).throw(RuntimeError("timeout")))
        d = check_identity(down, AGENT, UNIVERSITY, status_url)
        line("10 gate when the status URL does not answer", f"allowed={d.allowed} reason={d.reason}")


if __name__ == "__main__":
    asyncio.run(main())
