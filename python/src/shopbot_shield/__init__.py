"""shopbot-shield: prompt injection guard for store chatbots and AI shopping assistants.

Python port of the npm package of the same name. Rules are exported from the JavaScript source,
so both versions flag the same messages.
"""

from .output import SECRET_PATTERNS, OutputFlag, OutputVerdict, create_canary, scan_output
from .scan import CONTEXT_RULES, INPUT_RULES, OWASP, Flag, Rule, Verdict, normalize, rule, scan_context, scan_input, skeleton
from .shield import DEFAULT_REFUSAL, Shield
from .spotlight import Wrapped, wrap_untrusted

__all__ = [
    "scan_input", "scan_context", "scan_output", "wrap_untrusted", "create_canary", "normalize", "skeleton", "rule",
    "Shield", "Verdict", "Flag", "Rule", "OutputVerdict", "OutputFlag", "Wrapped",
    "INPUT_RULES", "CONTEXT_RULES", "OWASP", "SECRET_PATTERNS", "DEFAULT_REFUSAL",
]
__version__ = "0.1.0"
