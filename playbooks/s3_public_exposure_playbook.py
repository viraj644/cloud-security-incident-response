import json
import boto3

s3 = boto3.client("s3")

def handler(event, context):
    detail = event.get("detail", {})
    params = detail.get("requestParameters") or {}
    bucket = params.get("bucketName") or params.get("Bucket")
    if not bucket:
        return {"statusCode": 400, "body": "Bucket name not found in event"}

    # Save the current bucket policy as evidence before applying containment.
    evidence = None
    try:
        evidence = s3.get_bucket_policy(Bucket=bucket).get("Policy")
    except s3.exceptions.NoSuchBucket:
        return {"statusCode": 404, "body": "Bucket does not exist"}
    except Exception as exc:
        if "NoSuchBucketPolicy" not in str(exc) and "NoSuchBucketPolicy" not in getattr(exc, "response", {}).get("Error", {}).get("Code", ""):
            # A missing policy is normal; other errors should be visible.
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
            if code not in ("NoSuchBucketPolicy", "NoSuchBucketPolicyException"):
                raise

    if evidence:
        print("Existing bucket policy evidence:", evidence[:4000])

    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )

    # Remove public ACL grants. Private grants are not changed.
    acl = s3.get_bucket_acl(Bucket=bucket)
    public_uris = {
        "http://acs.amazonaws.com/groups/global/AllUsers",
        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
    }
    public_grants = [
        grant for grant in acl.get("Grants", [])
        if grant.get("Grantee", {}).get("URI") in public_uris
    ]
    if public_grants:
        s3.put_bucket_acl(Bucket=bucket, ACL="private")

    return {"statusCode": 200, "body": json.dumps({"bucket": bucket, "action": "public access blocked"})}
