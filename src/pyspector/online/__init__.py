"""Autonomous, verified-only research mode for PySpector.

Translates JSSpector's `online` + `evolve` pipeline to the Python ecosystem:
discover public Python repositories, statically scan them, **dynamically prove**
the high/critical findings, attempt a proven fix, gate on an independent peer
review, privately report only confirmed exploits to Satori (so the owner is
notified), and promote the anonymous fix recipes learned along the way.

Nothing is published on a model's say-so: AI is a bounded proposer; the verifier
and its oracles are the authority.
"""
