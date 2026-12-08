"""Runtime switches, read from environment variables on every request."""

import os
from enum import StrEnum


class Mode(StrEnum):
    stub = "stub"  # baseline extractors, no trained models, no downloads, no external APIs
    real = "real"  # call the module's service container; an unreachable service is an error, never a silent stub


def mode() -> Mode:
    """Default for every module: TM_MODEL_MODE."""
    return Mode(os.environ.get("TM_MODEL_MODE", "stub"))


def ttp_mode() -> Mode:
    """TM_TTP_MODE, falling back to TM_MODEL_MODE, so each service can be switched on when it is integrated."""
    return Mode(os.environ.get("TM_TTP_MODE") or mode())


def ioc_mode() -> Mode:
    """TM_IOC_MODE, falling back to TM_MODEL_MODE."""
    return Mode(os.environ.get("TM_IOC_MODE") or mode())


def ttp_url() -> str:
    return os.environ.get("TM_TTP_URL", "http://ttp:8001")


def ioc_url() -> str:
    return os.environ.get("TM_IOC_URL", "http://ioc:8002")


def ttp_timeout_s() -> float:
    return float(os.environ.get("TM_TTP_TIMEOUT_S", "600"))


def ioc_timeout_s() -> float:
    return float(os.environ.get("TM_IOC_TIMEOUT_S", "120"))


def ioc_hunt() -> bool:
    """TM_IOC_HUNT: run IOCHunter (paper Algorithm 1, IOC service /v1/hunt) on every analysed report. Default on."""
    return os.environ.get("TM_IOC_HUNT", "true").lower() not in {"0", "false", "no", "off"}


def ioc_hunt_max_lookups() -> int:
    """New (uncached) lookups IOCHunter may make for one report; the same budget as the D2 run."""
    return int(os.environ.get("TM_IOC_HUNT_MAX_LOOKUPS", "60"))


def ioc_hunt_timeout_s() -> float:
    """Hunting waits for paced provider lookups (15 s apart per source): allow up to 30 minutes."""
    return float(os.environ.get("TM_IOC_HUNT_TIMEOUT_S", "1800"))


def ioc_investigation_timeout_s() -> float:
    """Investigation requests wait for a whole lookup (provider pacing, a browser): up to a run's 600 s budget."""
    return float(os.environ.get("TM_IOC_INVESTIGATION_TIMEOUT_S", "600"))


def ioc_extended_types() -> bool:
    """TM_IOC_EXTENDED_TYPES: IOC-hunter also extracts emails and CVEs. Off by default, as in IOC-hunter."""
    return os.environ.get("TM_IOC_EXTENDED_TYPES", "false").strip().lower() in {"1", "true", "yes", "on"}
