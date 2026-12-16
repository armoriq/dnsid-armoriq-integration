"""Look up and verify one DNSid identity, the way an independent verifier does. Read-only.

Usage:
  python check_identity.py <agent-domain> [--trust <accountable-company> ...]

Steps (each one is something a relying party does on its own, with no help from ArmorIQ):
  1. Read the public _dnsid TXT record: who is accountable (gi), where status lives (su),
     which transparency log holds its history (lr).
  2. Fetch the status URL: is the identity ACTIVE right now? Also shows the cache header,
     because that header bounds how long a revoke can stay invisible.
  3. Run the dnsid library's full verification (record, keys, log evidence, status) with the
     bundled log roots. With --trust, the company must also be on your trusted list.
"""

from __future__ import annotations

import argparse
import sys

import dns.resolver
import httpx

from verifier_middleware import build_resolver


def read_record(domain: str) -> dict[str, str]:
    answer = dns.resolver.resolve(f"_dnsid.{domain}", "TXT")
    txt = "".join(part.decode() for rdata in answer for part in rdata.strings)
    return dict(p.strip().split("=", 1) for p in txt.split(";") if "=" in p)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("domain")
    parser.add_argument("--trust", action="append", default=[], help="accountable company (gi) to accept")
    args = parser.parse_args()
    domain = args.domain.strip().lower().rstrip(".")

    record = read_record(domain)
    print(f"1. record _dnsid.{domain}")
    for field in ("v", "gi", "su", "lr"):
        print(f"     {field} = {record.get(field)}")

    # su= comes from someone else's DNS record; fine for a CLI, but servers should block internal addresses.
    response = httpx.get(record["su"], headers={"accept": "application/json"}, timeout=10)
    print(f"2. status  HTTP {response.status_code}  state={response.json().get('state')}"
          f"  cache-control={response.headers.get('cache-control')!r}")

    trust = args.trust or [record["gi"]]
    print(f"3. library verification (trusted: {', '.join(trust)})")
    try:
        verified = build_resolver(trust).verify_domain(domain)
        print(f"     VERIFIED  domain={verified.domain}  gi={verified.record.gi}  state={verified.cached_state()}")
        return 0
    except Exception as exc:  # show the library's own code and reason
        print(f"     REFUSED   {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
