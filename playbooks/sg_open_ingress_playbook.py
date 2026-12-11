import json
import boto3

ec2 = boto3.client("ec2")
SENSITIVE_PORTS = {22, 3389, 3306, 5432, 1433, 6379, 27017}

def handler(event, context):
    detail = event.get("detail", {})
    params = detail.get("requestParameters") or {}
    group_id = params.get("groupId")
    if not group_id:
        return {"statusCode": 400, "body": "Security group ID not found in event"}

    response = ec2.describe_security_groups(GroupIds=[group_id])
    groups = response.get("SecurityGroups", [])
    if not groups:
        return {"statusCode": 404, "body": "Security group not found"}

    revoked = []
    for permission in groups[0].get("IpPermissions", []):
        from_port = permission.get("FromPort")
        to_port = permission.get("ToPort")
        protocol = permission.get("IpProtocol")
        if from_port is None or to_port is None:
            continue
        ports = set(range(from_port, to_port + 1))
        if not ports.intersection(SENSITIVE_PORTS):
            continue

        public_ipv4 = [
            item for item in permission.get("IpRanges", [])
            if item.get("CidrIp") == "0.0.0.0/0"
        ]
        public_ipv6 = [
            item for item in permission.get("Ipv6Ranges", [])
            if item.get("CidrIpv6") == "::/0"
        ]
        if not public_ipv4 and not public_ipv6:
            continue

        # Revoke only the public CIDR entries for this permission.
        revoke_permission = {
            "IpProtocol": protocol,
            "FromPort": from_port,
            "ToPort": to_port,
        }
        if public_ipv4:
            revoke_permission["IpRanges"] = public_ipv4
        if public_ipv6:
            revoke_permission["Ipv6Ranges"] = public_ipv6
        ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=[revoke_permission])
        revoked.append({"from": from_port, "to": to_port})

    return {"statusCode": 200, "body": json.dumps({"securityGroup": group_id, "revoked": revoked})}
