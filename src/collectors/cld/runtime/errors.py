"""
Exceptions raised by the OSHA multi-cloud runtime.

Runtime exceptions describe orchestration failures rather than failures
specific to AWS, Azure, Google Cloud, IBM Cloud, OpenStack, or another
provider.

Provider exceptions should remain provider exceptions until the executor
converts them into RuntimeIssue records.

Exception hierarchy:

    RuntimeErrorBase
        |
        +-- RuntimeConfigurationError
        |
        +-- RuntimePlanningError
        |
        +-- RuntimeExecutionError
                |
                +-- RuntimeDeadlineExceeded
                +-- RuntimeJobTimeout
                +-- RuntimeCancelled
"""

from __future__ import annotations


class RuntimeErrorBase(
    Exception
):
    """Base exception for runtime orchestration failures."""


class RuntimeConfigurationError(
    RuntimeErrorBase
):
    """Runtime configuration or dependency wiring is invalid."""


class RuntimePlanningError(
    RuntimeErrorBase
):
    """Collection-plan construction failed."""


class RuntimeExecutionError(
    RuntimeErrorBase
):
    """Runtime collection execution failed."""


class RuntimeDeadlineExceeded(
    RuntimeExecutionError
):
    """Overall runtime deadline has expired."""


class RuntimeJobTimeout(
    RuntimeExecutionError
):
    """One independently scheduled runtime job exceeded its timeout."""

    def __init__(
        self,
        job_id: str,
        timeout_seconds: float,
    ) -> None:
        if not job_id.strip():
            raise ValueError(
                "job_id must not be empty"
            )

        if timeout_seconds <= 0:
            raise ValueError(
                "timeout_seconds must be positive"
            )

        self.job_id = (
            job_id.strip()
        )

        self.timeout_seconds = float(
            timeout_seconds
        )

        super().__init__(
            f"runtime job {self.job_id!r} "
            f"timed out after "
            f"{self.timeout_seconds:g} seconds"
        )


class RuntimeCancelled(
    RuntimeExecutionError
):
    """Runtime execution was explicitly cancelled."""


__all__ = [
    "RuntimeCancelled",
    "RuntimeConfigurationError",
    "RuntimeDeadlineExceeded",
    "RuntimeErrorBase",
    "RuntimeExecutionError",
    "RuntimeJobTimeout",
    "RuntimePlanningError",
]
