"""Backward-compatible re-export of the AWS scanner."""

from tlscliff.providers.aws.scan import (  # noqa: F401
    GuardedClient,
    default_boto3_factory,
    dry_run_plan,
    scan_account,
)

__all__ = [
    "GuardedClient",
    "default_boto3_factory",
    "dry_run_plan",
    "scan_account",
]
