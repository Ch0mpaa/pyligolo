"""pyligolo — pure-python ligolo-ng v0.9.3 agent.

A protocol-compatible reimplementation of the ligolo-ng agent, so you can land
the agent in environments where you can't drop a Go binary (python-only RCE,
AV-blocked, minimal container). Pairs with the stock ``ligolo-proxy``.

Original ligolo-ng by Nicolas Chatelain (@nicocha30), licensed AGPL-3.0:
https://github.com/nicocha30/ligolo-ng

This project is an *independent, interoperable* agent. It is not affiliated
with or endorsed by the upstream project. Same licence (AGPL-3.0) applies.
"""
from .agent import run

__all__ = ["run"]
__version__ = "0.1.0"
