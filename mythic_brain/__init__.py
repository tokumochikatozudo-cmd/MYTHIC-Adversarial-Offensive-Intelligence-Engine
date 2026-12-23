"""MYTHIC's shared dual-brain orchestration layer.

OpenMythos supplies a locally trained routing model. PentestGPT supplies a
separate read-only repository reviewer. Deterministic MYTHIC code owns policy,
scope validation, persistence, and the final job lifecycle.
"""

__version__ = "0.1.0"
