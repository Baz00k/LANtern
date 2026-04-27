from __future__ import annotations

from lantern.classification_types import (
    ConcernLevel,
    ConfidenceLevel,
    DeviceFamily,
    FamilyDecision,
)
from lantern.families_facts import DeviceFacts, build_device_facts
from lantern.families_rules import CAMERA_EVIDENCE_RULES, FAMILY_LABELS, FAMILY_RULES
from lantern.models import DeviceRecord
from lantern.probes.ports import MEDIA_PORTS


def humanize_device_family(family: DeviceFamily | str) -> str:
    if isinstance(family, str):
        try:
            family = DeviceFamily(family)
        except ValueError:
            return family.replace("_", " ").title()
    return FAMILY_LABELS.get(family, family.value.replace("_", " ").title())


def decide_device_family(facts: DeviceFacts) -> FamilyDecision:
    for rule in FAMILY_RULES:
        if rule.predicate(facts):
            return rule.decision
    return FamilyDecision(
        family=DeviceFamily.OBSERVED_HOST,
        confidence=ConfidenceLevel.LOW,
        concern=ConcernLevel.INFORMATIONAL,
        reason=None,  # type: ignore[arg-type]
        evidence_tag="",
    )


def apply_family_decision(device: DeviceRecord, decision: FamilyDecision) -> None:
    device.device_family = decision.family
    device.confidence = decision.confidence
    device.concern = decision.concern
    if decision.evidence_tag:
        device.evidence_tags = sorted(
            set(device.evidence_tags + [decision.evidence_tag])
        )
    if decision.reason:
        device.reasons = sorted(set(device.reasons + [decision.reason]))


def apply_evidence_rules(device: DeviceRecord, facts: DeviceFacts) -> None:
    for rule in CAMERA_EVIDENCE_RULES:
        if rule.predicate(facts):
            device.evidence_tags = sorted(
                set(device.evidence_tags + [rule.evidence_tag])
            )
            device.reasons = sorted(set(device.reasons + [rule.reason]))


def classify_device_family(device: DeviceRecord) -> None:
    facts = build_device_facts(device, media_ports=set(MEDIA_PORTS))
    apply_evidence_rules(device, facts)
    decision = decide_device_family(facts)
    apply_family_decision(device, decision)
