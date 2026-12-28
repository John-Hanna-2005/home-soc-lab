"""Loads Sigma rules and converts them to Loki queries."""

from dataclasses import dataclass
from pathlib import Path

from sigma.backends.loki import LogQLBackend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.pipelines.loki import LokiCustomAttributes, SetCustomAttributeTransformation
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline


@dataclass(frozen=True)
class Detection:
    title: str
    level: str
    techniques: tuple[str, ...]
    query: str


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
            )
        ],
    )


def load(directory: Path) -> list[Detection]:
    """Return every rule that raises an alert. Base rules are used only through these."""
    collection = SigmaCollection.load_ruleset([directory])
    backend = LogQLBackend(processing_pipeline=lab_pipeline(), add_line_filters=True)
    queries = {}
    backend.convert(collection)
    for rule in collection.rules:
        if isinstance(rule, SigmaCorrelationRule):
            queries[rule.id] = Detection(
                title=rule.title,
                level=str(rule.level).lower(),
                techniques=tuple(
                    tag.name.upper()
                    for tag in rule.tags
                    if tag.namespace == "attack" and tag.name[:1] == "t" and tag.name[1:2].isdigit()
                ),
                query=rule.get_conversion_result()[0],
            )
    return list(queries.values())
