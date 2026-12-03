"""Output contracts (mirrors packages/core/src/investigation/contract.ts; the control plane re-validates)."""
from __future__ import annotations

import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Severity = Literal["info", "low", "medium", "high", "critical"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EvidenceItem(_Strict):
    event_id: str = Field(pattern=r"^[0-9a-f-]{36}$", description="UUID of an event returned by a tool in THIS run")
    claim: str = Field(min_length=3, max_length=2000)
    cited_fields: dict[str, str | int | None] | None = Field(
        default=None,
        description="Optional exact field values from the event (source_ip, destination_ip, principal, resource_id, action, status, http_status, url_path, event_timestamp). Each is verified.",
    )


class TimelineItem(_Strict):
    timestamp: str
    description: str = Field(max_length=1000)
    event_id: str | None = None


class Entities(_Strict):
    ips: list[str] = []
    principals: list[str] = []
    resources: list[str] = []


class Impact(_Strict):
    outcome: Literal["succeeded", "failed", "blocked", "unknown"]
    scope: str = Field(max_length=2000)
    data_exposure: Literal["none_observed", "possible", "confirmed", "unknown"]


class Recommendation(_Strict):
    action: str = Field(max_length=500)
    rationale: str = Field(max_length=2000)
    priority: Literal["low", "medium", "high", "urgent"]


class InvestigationContract(_Strict):
    case_id: str = Field(pattern=r"^CASE-\d{4,}$")
    verdict: Literal["confirmed", "likely", "benign", "inconclusive", "needs_more_data"]
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    summary: str = Field(min_length=10, max_length=6000)
    timeline: list[TimelineItem] = Field(max_length=200)
    entities: Entities
    evidence: list[EvidenceItem] = Field(max_length=100)
    contradictory_evidence: list[EvidenceItem] = Field(max_length=100)
    impact_assessment: Impact
    recommended_actions: list[Recommendation] = Field(max_length=20)
    requires_human_approval: Literal[True]
    abstention_reason: str | None = None


# ---------- contract v2 (campaign-aware) ----------
# Mirrors ATTACK_TECHNIQUES in packages/core/src/investigation/attack.ts (parents; sub-techniques allowed).
ATTACK_TECHNIQUES = frozenset("""
T1589 T1590 T1591 T1592 T1593 T1594 T1595 T1596 T1597 T1598 T1583 T1584 T1585 T1586 T1587 T1588 T1608 T1650
T1078 T1133 T1189 T1190 T1195 T1199 T1566 T1059 T1203 T1204 T1053 T1609 T1610 T1648 T1651
T1098 T1136 T1505 T1525 T1543 T1546 T1547 T1556 T1574 T1548 T1068 T1484 T1611 T1134
T1562 T1070 T1036 T1027 T1550 T1564 T1578 T1535 T1222 T1606 T1211 T1140 T1497
T1110 T1555 T1552 T1528 T1539 T1621 T1649 T1557 T1040 T1003 T1056 T1111 T1212 T1558
T1087 T1069 T1526 T1580 T1538 T1619 T1046 T1082 T1083 T1018 T1057 T1201 T1135 T1033 T1007 T1049 T1016 T1518 T1613 T1654
T1021 T1210 T1534 T1570 T1563 T1072 T1530 T1213 T1005 T1039 T1074 T1114 T1119 T1560 T1602
T1071 T1090 T1105 T1572 T1102 T1573 T1095 T1571 T1219 T1568 T1048 T1041 T1567 T1537 T1020 T1030
T1485 T1486 T1490 T1496 T1498 T1499 T1529 T1531 T1561 T1565 T1489 T1491 T1657
""".split())
HEDGE_RE = re.compile(r"\b(likely|probably|possibly|perhaps|may|might|could|appears?|seems?|suggests?|presumably|suspected|indicat(?:e|es|ing) that)\b", re.I)
STAGES = Literal["reconnaissance", "resource_development", "initial_access", "execution", "persistence", "privilege_escalation",
                 "defense_evasion", "credential_access", "discovery", "lateral_movement", "collection", "command_and_control",
                 "exfiltration", "impact"]
FEATURES = Literal[
    "event_count", "request_rate_per_min", "interarrival_cv", "median_gap_seconds", "path_breadth", "distinct_paths", "enumeration_score",
    "not_found_ratio", "not_found_breadth", "forbidden_ratio", "error_ratio", "method_diversity", "novel_path_ratio", "adaptive_retry_count",
    "adaptive_retry_ratio", "error_then_success", "api_breadth", "denied_api_breadth", "permission_probe_ratio", "credential_discovery_count",
    "privilege_exploration_count", "auth_failure_count", "distinct_principals", "distinct_source_ips", "distinct_user_agents", "parallel_actors"]
_UUID = r"^[0-9a-f-]{36}$"


class Observation(_Strict):
    statement: str = Field(min_length=5, max_length=1000, description="A FACT the cited events show. No speculation words (likely, may, suggests…).")
    event_ids: list[str] = Field(min_length=1, max_length=20)

    @field_validator("statement")
    @classmethod
    def _no_hedge(cls, v: str) -> str:
        m = HEDGE_RE.search(v)
        if m:
            raise ValueError(f'"{m.group(0)}" is speculation; state only what the events show, or move it to hypotheses')
        return v


class Hypothesis(_Strict):
    statement: str = Field(min_length=5, max_length=1000)
    confidence: float = Field(ge=0, le=1)
    supporting_event_ids: list[str] = Field(default_factory=list, max_length=20)
    supporting_link_ids: list[str] = Field(default_factory=list, max_length=20, description="link_id values from get_entity_links")
    would_confirm: str = Field(min_length=3, max_length=500)
    would_refute: str = Field(min_length=3, max_length=500)

    @model_validator(mode="after")
    def _supported(self):
        if not self.supporting_event_ids and not self.supporting_link_ids:
            raise ValueError("a hypothesis needs at least one supporting event or correlation link")
        return self


class Unknown(_Strict):
    question: str = Field(min_length=5, max_length=500)
    why_unknown: str = Field(min_length=3, max_length=500)
    data_needed: str = Field(min_length=3, max_length=500)


class Technique(_Strict):
    mitre_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    name: str = Field(min_length=3, max_length=200)
    evidence_event_ids: list[str] = Field(min_length=1, max_length=20)

    @field_validator("mitre_id")
    @classmethod
    def _known(cls, v: str) -> str:
        if v[:5] not in ATTACK_TECHNIQUES:
            raise ValueError(f"{v} is not in Vigil's bundled ATT&CK list; omit techniques you cannot map with confidence")
        return v


class Objective(_Strict):
    likely_objectives: list[str] = Field(max_length=5)
    basis_hypotheses: list[int] = Field(max_length=20, description="indexes into hypotheses")
    stage: STAGES | None
    confidence: float = Field(ge=0, le=1)


class CampaignAssessment(_Strict):
    coordinated: Literal["yes", "likely", "no", "unknown"]
    actor_count: int = Field(ge=0)
    basis_link_ids: list[str] = Field(max_length=50, description="link_id values from get_entity_links")


class AutomationAssessment(_Strict):
    assessment: Literal["machine_like", "human_like", "mixed", "unknown"]
    basis: str = Field(min_length=3, max_length=1000, description="Behaviour only (timing, breadth, adaptation). Never name a model, vendor or agent framework.")
    cited_features: dict[FEATURES, float] = Field(default_factory=dict)


class InvestigationContractV2(InvestigationContract):
    contract_version: Literal[2]
    observations: list[Observation] = Field(max_length=50)
    hypotheses: list[Hypothesis] = Field(max_length=20)
    unknowns: list[Unknown] = Field(max_length=20)
    techniques: list[Technique] = Field(max_length=30)
    objective_assessment: Objective | None
    campaign_assessment: CampaignAssessment
    automation_assessment: AutomationAssessment

    @model_validator(mode="after")
    def _consistency(self):
        if self.verdict in ("inconclusive", "needs_more_data") and not self.unknowns:
            raise ValueError(f"verdict {self.verdict} must list what is unknown")
        if self.objective_assessment:
            for n in self.objective_assessment.basis_hypotheses:
                if n >= len(self.hypotheses):
                    raise ValueError(f"objective_assessment.basis_hypotheses refers to missing hypothesis #{n}")
        if self.campaign_assessment.coordinated in ("yes", "likely") and not self.campaign_assessment.basis_link_ids:
            raise ValueError("a coordinated campaign assessment must cite correlation link ids")
        return self


class TriageOutput(_Strict):
    should_investigate: bool
    rationale: str = Field(min_length=5, max_length=4000)
    priority: Literal["low", "medium", "high", "urgent"]
    related_event_ids: list[str] = Field(default_factory=list, max_length=100)
    unexplained_patterns: list[str] = Field(default_factory=list, max_length=20)


OUTPUT_MODEL = {"detection_analyst": TriageOutput, "investigation_analyst": InvestigationContractV2}
