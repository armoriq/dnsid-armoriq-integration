"""Offline tests for the samples: python -m pytest -q test_samples.py

Real keys and real RFC 9421 signatures; only DNS/log/status lookups are stood in
(offline_directory.py). No network.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from dnsid_signing import sign
from offline_directory import OfflineDirectory
from status_gate import StatusCache, check_identity
from verifier_middleware import DnsidVerifier, parse_trusted_entities

URL = "https://tools.university.example"
AGENT, UNI = "agent.university.example", "university.example"
BODY = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode()
HEADERS = {"content-type": "application/json"}


async def ok_app(scope, receive, send):
    caller = scope["state"]["dnsid_caller"]
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": caller.domain.encode()})


def post(server, headers, body=BODY, path="/mcp"):
    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=server), base_url=URL) as c:
            return await c.post(path, headers=headers, content=body)
    return asyncio.run(go())


@pytest.fixture
def world():
    directory = OfflineDirectory([UNI])
    agent = directory.issue(AGENT, UNI)
    return directory, agent, DnsidVerifier(ok_app, resolver=directory, public_url=URL)


def test_signed_call_from_trusted_active_agent_passes(world):
    _, agent, server = world
    r = post(server, sign(agent, "POST", f"{URL}/mcp", BODY, HEADERS))
    assert (r.status_code, r.text) == (200, AGENT)


def test_unsigned_call_is_refused(world):
    assert post(world[2], HEADERS).status_code == 401


def test_replayed_signature_is_refused(world):
    _, agent, server = world
    headers = sign(agent, "POST", f"{URL}/mcp", BODY, HEADERS)
    assert post(server, headers).status_code == 200
    assert post(server, headers).status_code == 401


def test_tampered_body_is_refused(world):
    _, agent, server = world
    headers = sign(agent, "POST", f"{URL}/mcp", BODY, HEADERS)
    assert post(server, headers, body=BODY.replace(b"tools/list", b"tools/call")).status_code == 401


def test_signature_for_another_path_is_refused(world):
    _, agent, server = world
    headers = sign(agent, "POST", f"{URL}/other", BODY, HEADERS)
    assert post(server, headers, path="/mcp").status_code == 401


def test_untrusted_company_is_refused(world):
    directory, _, server = world
    outsider = directory.issue("agent.othercorp.example", "othercorp.example")
    assert post(server, sign(outsider, "POST", f"{URL}/mcp", BODY, HEADERS)).status_code == 401


def test_revoked_identity_is_refused_by_the_tool_server(world):
    directory, agent, server = world
    directory.revoke(AGENT)
    assert post(server, sign(agent, "POST", f"{URL}/mcp", BODY, HEADERS)).status_code == 401


def test_status_lookup_failure_is_refused(world):
    directory, agent, server = world
    directory.status_down = True
    assert post(server, sign(agent, "POST", f"{URL}/mcp", BODY, HEADERS)).status_code == 401


def test_verifier_requires_https_public_url():
    with pytest.raises(ValueError):
        DnsidVerifier(ok_app, resolver=None, public_url="http://tools.example")


def test_sign_refuses_plain_http(world):
    with pytest.raises(ValueError):
        sign(world[1], "POST", "http://tools.example/mcp", BODY)


def test_gate_blocks_revoked_after_cache_expiry():
    state, clock = ["ACTIVE"], [0.0]
    cache = StatusCache(ttl_seconds=15, fetch=lambda url: state[0], now=lambda: clock[0])
    assert check_identity(cache, AGENT, UNI, "https://s.example/x").allowed
    state[0] = "REVOKED"
    clock[0] = 14.9
    assert check_identity(cache, AGENT, UNI, "https://s.example/x").allowed  # still cached
    clock[0] = 15.0
    decision = check_identity(cache, AGENT, UNI, "https://s.example/x")
    assert (decision.allowed, decision.reason) == (False, "dnsid_not_active")


def test_gate_fails_closed_and_never_caches_a_failure():
    calls = []

    def flaky(url):
        calls.append(url)
        if len(calls) == 1:
            raise RuntimeError("timeout")
        return "ACTIVE"

    cache = StatusCache(fetch=flaky)
    first = check_identity(cache, AGENT, UNI, "https://s.example/x")
    assert (first.allowed, first.reason) == (False, "dnsid_unverifiable")
    assert check_identity(cache, AGENT, UNI, "https://s.example/x").allowed
    assert len(calls) == 2


def test_parse_trusted_entities():
    assert parse_trusted_entities(" University.Example. ,b.example,,university.example") == ["university.example", "b.example"]
