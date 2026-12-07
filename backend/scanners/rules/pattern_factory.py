"""Shared data-driven pattern rule factory for VibeCheck static rules."""

from dataclasses import dataclass
import re
from typing import List, Optional, Pattern, Set, Tuple, Type

from backend.scanners.masking import sanitize_text
from backend.scanners.rules.base import BaseRule, RuleMatch


@dataclass(frozen=True)
class PatternRuleSpec:
    """Declarative specification for a high-signal static pattern rule."""

    rule_id: str
    category: str
    title: str
    severity: str
    confidence: str
    supported_extensions: Set[str]
    pattern: Pattern[str]
    impact: str
    recommendation: str
    verification_steps: Tuple[str, ...]
    negative_pattern: Optional[Pattern[str]] = None
    skip_comments: bool = True
    description: str = ""


def build_pattern_rule(spec: PatternRuleSpec) -> Type[BaseRule]:
    """Generate a concrete BaseRule subclass from a PatternRuleSpec."""

    class _GeneratedPatternRule(BaseRule):
        rule_id = spec.rule_id
        category = spec.category
        title = spec.title
        severity = spec.severity
        confidence = spec.confidence
        supported_extensions = spec.supported_extensions
        description = spec.description or spec.title

        def scan_file(self, file_path: str, content: str) -> List[RuleMatch]:
            matches: List[RuleMatch] = []
            lines = content.splitlines()
            for idx, line in enumerate(lines, start=1):
                stripped = line.strip()
                if not stripped:
                    continue
                if spec.skip_comments and stripped.startswith(("#", "//", "/*", "*")):
                    continue
                if spec.pattern.search(line):
                    if spec.negative_pattern and spec.negative_pattern.search(line):
                        continue
                    safe_snip = sanitize_text(stripped[:220])
                    matches.append(
                        RuleMatch(
                            rule_id=self.rule_id,
                            category=self.category,
                            title=self.title,
                            severity=self.severity,
                            confidence=self.confidence,
                            file_path=file_path,
                            line_start=idx,
                            line_end=idx,
                            snippet=safe_snip,
                            evidence=f"Pattern `{self.rule_id}` matched at line {idx}: `{safe_snip}`",
                            impact=spec.impact,
                            recommendation=spec.recommendation,
                            verification_steps=list(spec.verification_steps),
                        )
                    )
            return matches

    _GeneratedPatternRule.__name__ = "".join(
        part.capitalize() for part in spec.rule_id.replace("-", "_").split("_")
    ) + "Rule"
    return _GeneratedPatternRule


def build_rule_classes(specs: List[PatternRuleSpec]) -> List[Type[BaseRule]]:
    """Build a list of BaseRule classes from PatternRuleSpec definitions."""
    return [build_pattern_rule(s) for s in specs]
