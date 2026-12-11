import json
import os
import boto3

sns = boto3.client("sns")
TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")

WATCHED_EVENTS = {
    "PutBucketPolicy", "PutBucketAcl", "PutBucketPublicAccessBlock",
    "AuthorizeSecurityGroupIngress", "RevokeSecurityGroupIngress",
    "CreateAccessKey", "CreateLoginProfile", "UpdateAssumeRolePolicy",
    "AttachUserPolicy", "PutUserPolicy", "ConsoleLogin",
}

def handler(event, context):
    detail = event.get("detail", {})
    event_name = detail.get("eventName", "UnknownEvent")
    if event_name not in WATCHED_EVENTS:
        return {"statusCode": 200, "body": "Event not selected"}

    identity = detail.get("userIdentity", {})
    user = identity.get("arn") or identity.get("principalId") or "Unknown identity"
    source_ip = detail.get("sourceIPAddress", "Unknown")
    region = detail.get("awsRegion", "Unknown")
    event_time = detail.get("eventTime", "Unknown")
    resources = detail.get("requestParameters", {})
    message = (
        "Cloud security alert\n"
        f"Event: {event_name}\n"
        f"Identity: {user}\n"
        f"Source IP: {source_ip}\n"
        f"Region: {region}\n"
        f"Time: {event_time}\n"
        f"Request details: {json.dumps(resources, default=str)[:2500]}\n"
        "Next step: verify whether this activity was approved and review the affected resource."
    )
    if not TOPIC_ARN:
        raise ValueError("SNS_TOPIC_ARN environment variable is missing")
    sns.publish(TopicArn=TOPIC_ARN, Subject=f"Cloud security alert: {event_name}"[:100], Message=message)
    return {"statusCode": 200, "body": "Alert sent"}
