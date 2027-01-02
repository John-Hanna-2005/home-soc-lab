"""Loads Sigma rules and converts them to Loki queries."""

from dataclasses import dataclass
from pathlib import Path

from sigma.backends.loki import LogQLBackend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule, SigmaCorrelationType
from sigma.pipelines.loki import LokiCustomAttributes, SetCustomAttributeTransformation
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline


@dataclass(frozen=True)
class Detection:
    title: str
    level: str
    techniques: tuple[str, ...]
    query: str
    # Set for an ordered rule: `query` must already match at the time of an event
    # that `followed_by` returns. Both must fall within `window_seconds`.
    followed_by: str | None = None
    window_seconds: int = 0


def lab_pipeline() -> ProcessingPipeline:
    """Point each Sigma log source at the Loki stream that holds it."""
    return ProcessingPipeline(
        name="SOC lab",
        items=[
            ProcessingItem(
                transformation=SetCustomAttributeTransformation(
                    attribute=LokiCustomAttributes.LOGSOURCE_SELECTION.value,
                    value='{job="sshd"}',
                ),
                rule_conditions=[LogsourceCondition(product="linux", service="sshd")],
            ),
            ProcessingItem(
                transformation=SetCustomAttributeTransformation(
                    attribute=LokiCustomAttributes.LOGSOURCE_SELECTION.value,
                    value='{job="nginx"}',
                ),
                rule_conditions=[LogsourceCondition(category="webserver")],
            ),
        ],
    )


def is_ordered(rule: object) -> bool:
    return (
        isinstance(rule, SigmaCorrelationRule)
        and rule.type == SigmaCorrelationType.TEMPORAL_ORDERED
    )


def describe(rule: SigmaCorrelationRule, query: str, **ordering) -> Detection:
    return Detection(
        title=rule.title,
        level=str(rule.level).lower(),
        techniques=tuple(
            tag.name.upper()
            for tag in rule.tags
            if tag.namespace == "attack" and tag.name[:1] == "t" and tag.name[1:2].isdigit()
        ),
        query=query,
        **ordering,
    )


def describe_ordered(rule: SigmaCorrelationRule) -> Detection:
    """Turn "an alert, then an event" into the two queries that check it.

    The Loki backend can't convert ordered correlations, so `soclab detect` checks the
    order itself. Any other shape of ordered rule is rejected, not half checked.
    """
    steps = [reference.rule for reference in rule.rules]
    if not (
        len(steps) == 2
        and isinstance(steps[0], SigmaCorrelationRule)
        and not is_ordered(steps[0])
        and not isinstance(steps[1], SigmaCorrelationRule)
        and not rule.aliases.aliases
        and rule.group_by == steps[0].group_by
        and rule.timespan.seconds == steps[0].timespan.seconds
    ):
        raise ValueError(
            f"unsupported ordered rule {rule.title!r}: it must list a correlation then an event "
            "rule, with no aliases and the same group-by and timespan as the correlation"
        )
    return describe(
        rule,
        steps[0].get_conversion_result()[0],
        followed_by=steps[1].get_conversion_result()[0],
        window_seconds=rule.timespan.seconds,
    )


def load(directory: Path) -> list[Detection]:
    """Return every rule that raises an alert. Base rules are used only through these."""
    collection = SigmaCollection.load_ruleset([directory])
    backend = LogQLBackend(processing_pipeline=lab_pipeline(), add_line_filters=True)
    ordered = [rule for rule in collection.rules if is_ordered(rule)]
    collection.rules = [rule for rule in collection.rules if not is_ordered(rule)]
    backend.convert(collection)
    return [
        describe(rule, rule.get_conversion_result()[0])
        for rule in collection.rules
        if isinstance(rule, SigmaCorrelationRule)
    ] + [describe_ordered(rule) for rule in ordered]
