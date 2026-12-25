"""Feature extraction: turning raw traffic into numbers a model can learn from."""
from aegis.features.http import (  # noqa: F401
    BEHAVIOR_FEATURES,
    FEATURE_DESCRIPTIONS,
    FEATURE_NAMES,
    PAYLOAD_FEATURES,
    BehaviorTracker,
    FeatureExtractor,
    compute_payload_features,
)
