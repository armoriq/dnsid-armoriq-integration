# DNSid × ArmorIQ: integration notes and samples

**DNSid proves who an AI agent is. ArmorIQ decides what it may do. One revoke at DNSid stops the agent everywhere.**

This repository is the technical hand-over for the joint DNSid and ArmorIQ demo: how the integration works, how to
reproduce it, the limits we found, and small runnable samples. It does not contain ArmorIQ's platform code.

## Read in this order
1. [Overview](01-overview.md): the problem, the parts, what the demos showed
2. [Architecture](02-architecture.md): the four touchpoints and what each side checks
3. [Setup](03-setup.md): reproduce offline, against a real DNSid identity, and with ArmorIQ
4. [Request flow](04-request-flow.md): one tool call, step by step, and what is refused
5. [Revocation](05-revocation.md): what happens after a revoke, with measured timings
6. [Demo flow and narration](06-demo-flow-and-narration.md): draft scenes and narration for the joint video
7. [Limits](07-limits.md): known limits, each with its evidence

## Try it in five minutes
```bash
cd samples
python3 -m venv .venv && . .venv/bin/activate    # Python 3.11 or newer
pip install -r requirements.txt
python demo_offline.py                            # signed call, replay, tamper, untrusted, revoke, outage
python -m pytest -q                               # 13 offline tests
```

## Built on
- [`dnsid`](https://github.com/dnsid-ai/dnsid-py) (Known, Apache-2.0) for identity verification and RFC 9421 HTTP
  Message Signatures. Known's documentation: https://docs.dnsid.ai
- [`httpx`](https://www.python-httpx.org/) for HTTP.

## License
MIT, see [LICENSE](LICENSE). Names such as "Example University" and `university.example` are made up; `.example`
is reserved for documentation by RFC 2606.
