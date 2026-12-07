"""모든 검사 규칙."""
from detector.rules.base import ALL_KINDS, CLIENTISH, Match, Rule, ScanContext, arg_range
from detector.rules import env, logic, payments, secrets

ALL_RULES: list[Rule] = [*secrets.RULES, *env.RULES, *logic.RULES, *payments.RULES]

__all__ = ["ALL_KINDS", "ALL_RULES", "CLIENTISH", "Match", "Rule", "ScanContext", "arg_range"]
