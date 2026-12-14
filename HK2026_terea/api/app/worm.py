"""Create-only authorization for the two MinIO archives."""
import re

READ = frozenset({
    "s3:ListBucket", "s3:ListBucketVersions", "s3:GetBucketLocation",
    "s3:GetBucketVersioning", "s3:GetBucketObjectLockConfiguration",
    "s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectRetention",
    "s3:GetObjectLegalHold", "s3:GetObjectTagging", "s3:GetObjectVersionTagging",
    "s3:GetBucketPolicy", "s3:GetBucketNotification", "s3:GetLifecycleConfiguration",
})
SETUP = frozenset({"s3:CreateBucket", "s3:PutBucketObjectLockConfiguration", "s3:PutBucketVersioning"})
SIGNED = re.compile(r"(?:^|,\s*)SignedHeaders=([a-z0-9;-]+)(?:,|$)")


def permitted(args, owner, initializing):
    if not isinstance(args, dict) or args.get("owner") is not True or args.get("account") != owner:
        return False
    action = args.get("action")
    if action == "s3:ListAllMyBuckets":
        return True
    if args.get("bucket") != "logs" or not isinstance(action, str):
        return False
    if action in READ or (initializing and action in SETUP):
        return True
    if action != "s3:PutObject":
        return False
    conditions = args.get("conditions")
    if not isinstance(conditions, dict) or conditions.get("If-None-Match") != ["*"]:
        return False
    # MinIO combines query parameters with headers in conditions. Require the
    # actual HTTP precondition in the SigV4 signed headers as well.
    auth = conditions.get("Authorization")
    if not isinstance(auth, list) or len(auth) != 1 or not isinstance(auth[0], str):
        return False
    signed = SIGNED.search(auth[0])
    if not signed or "if-none-match" not in signed.group(1).split(";"):
        return False
    for key, values in conditions.items():
        # Older servers add versionid=[""] even for a new, unversioned request.
        if key.lower() == "versionid" and values not in ([""], []):
            return False
        if key.lower() in {"x-amz-copy-source", "uploadid", "uploads", "partnumber",
                           "x-http-method-override"}:
            return False
    return True
