"""kanit — evidence-first security findings for AI agents.

The rule the whole project exists for:

    No working proof, no finding.

A claim is not a finding. A finding is a claim that has been replayed,
shown to be deterministic, and shown to differ from a legitimate control
request. Anything else stays in ``unverified_claims`` and is never counted.
"""

__version__ = "0.1.0"

from .evidence import Finding, Report, verify_claim  # noqa: F401

__all__ = ["Finding", "Report", "verify_claim", "__version__"]
