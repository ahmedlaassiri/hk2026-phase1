"""Exclusive writes are required even when MinIO authenticates the root owner."""
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.worm import permitted


def operation(action="s3:PutObject"):
    return {"owner": True, "account": "owner", "action": action, "bucket": "logs",
            "conditions": {"If-None-Match": ["*"],
                           "Authorization": ["AWS4-HMAC-SHA256 Credential=test, SignedHeaders=host;if-none-match;x-amz-date, Signature=test"]}}


def test_create_only_and_legacy_version():
    args = operation()
    assert permitted(args, "owner", False)
    args["conditions"]["versionid"] = [""]
    assert permitted(args, "owner", False)
    args["conditions"]["versionid"] = ["old"]
    assert not permitted(args, "owner", False)


@pytest.mark.parametrize("action", [
    "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:DeleteBucket",
    "s3:BypassGovernanceRetention", "s3:PutObjectRetention", "s3:PutBucketPolicy",
    "s3:PutBucketObjectLockConfiguration", "admin:ConfigUpdate",
])
def test_mutations_denied(action):
    assert not permitted(operation(action), "owner", False)


def test_reject_unconditional_and_unsigned_writes():
    args = operation()
    args["conditions"].pop("If-None-Match")
    assert not permitted(args, "owner", False)
    args = operation()
    args["conditions"]["Authorization"] = ["SignedHeaders=host;x-amz-date, Signature=test"]
    assert not permitted(args, "owner", False)
    assert not permitted(operation(), "other", False)


def test_bootstrap_and_read():
    assert permitted(operation("s3:CreateBucket"), "owner", True)
    assert not permitted(operation("s3:CreateBucket"), "owner", False)
    assert permitted(operation("s3:GetObjectVersion"), "owner", False)
