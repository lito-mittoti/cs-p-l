"""Domain configuration and constraints for Variant 7 (Lab 3)."""

DOMAIN_TITLE = "Incident Response Time API (Variant 7)"
DOMAIN_DESCRIPTION = (
    "Training Web API for tracking incident response time measurements "
    "(Variant 7). Category defines incident type (account, network, endpoint), "
    "value is response duration in minutes (>= 0), response threshold is "
    "30.0 minutes, and status tracks processing state (new, in_progress, done)."
)
UNIT = "minutes"
THRESHOLD = 30.0
MIN_VALUE = 0.0
ALLOWED_STATUSES = ("new", "in_progress", "done")
