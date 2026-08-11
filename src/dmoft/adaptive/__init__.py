"""Measured, payload-aware PrismGlyph optical planning."""

from dmoft.adaptive.io import AdaptivePlanInput, parse_adaptive_plan_json
from dmoft.adaptive.models import (
    ActivationEvidence,
    ActivationState,
    AdaptiveDecision,
    CandidateEvaluation,
    ChannelMeasurement,
    ColorObservation,
    DecisionConstraints,
    GlyphShape,
    Lattice,
    OpticalCandidate,
    PayloadDescriptor,
    PayloadKind,
    PayloadPolicy,
)
from dmoft.adaptive.planner import (
    palette_separation,
    payload_policy_for,
    plan_adaptive_profile,
    wilson_interval,
)
from dmoft.adaptive.registry import default_optical_candidates

__all__ = [
    "ActivationEvidence",
    "ActivationState",
    "AdaptiveDecision",
    "AdaptivePlanInput",
    "CandidateEvaluation",
    "ChannelMeasurement",
    "ColorObservation",
    "DecisionConstraints",
    "GlyphShape",
    "Lattice",
    "OpticalCandidate",
    "PayloadDescriptor",
    "PayloadKind",
    "PayloadPolicy",
    "default_optical_candidates",
    "palette_separation",
    "parse_adaptive_plan_json",
    "payload_policy_for",
    "plan_adaptive_profile",
    "wilson_interval",
]
