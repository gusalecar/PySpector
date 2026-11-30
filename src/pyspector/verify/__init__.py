"""Dynamic verification for PySpector.

This package turns a *static* PySpector finding into a *proven* one by building a
concrete request that drives attacker-controlled input to the vulnerable sink and
observing an oracle that only a real exploit can satisfy. It is the Python-ecosystem
counterpart of JSSpector's Rust ``verify/`` module.

Design principles carried over from JSSpector:

* **Deterministic first.** The engine builds the request and the oracle from the
  static finding; no model decides what is true. A finding is only ``Verified``
  when the exact reproduced request satisfies the oracle *and* a same-route
  negative control proves the signal is not part of the endpoint's normal output.
* **Language-agnostic oracles.** The oracle set (arithmetic products, planted
  canaries, ``/etc/passwd`` reads, command-output callbacks) does not depend on
  the target language.
* **Two runtimes, Docker optional.** A target can be exercised inside Docker
  (default on a workstation, isolates DB services) or directly in an
  already-disposable sandbox such as a Satori CI job (``local`` runtime).
"""

from .finding import Finding, VulnClass
from .outcome import Outcome, Reproduction, OutcomeKind

__all__ = ["Finding", "VulnClass", "Outcome", "Reproduction", "OutcomeKind"]
