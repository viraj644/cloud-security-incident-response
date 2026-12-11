import importlib.util
import pathlib
import unittest
from unittest.mock import MagicMock, patch

BASE = pathlib.Path(__file__).resolve().parents[1]

def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, BASE / "playbooks" / filename)
    module = importlib.util.module_from_spec(spec)
    # Prevent boto3 from needing real AWS credentials or a configured region
    # while the module is imported for unit testing.
    with patch("boto3.client", return_value=MagicMock()):
        spec.loader.exec_module(module)
    return module

class S3PlaybookTests(unittest.TestCase):
    def test_missing_bucket_returns_400(self):
        module = load_module("s3_playbook", "s3_public_exposure_playbook.py")
        with patch.object(module, "s3") as client:
            result = module.handler({"detail": {"requestParameters": {}}}, None)
        self.assertEqual(result["statusCode"], 400)

    def test_bucket_is_locked_down(self):
        module = load_module("s3_playbook", "s3_public_exposure_playbook.py")
        with patch.object(module, "s3") as client:
            client.get_bucket_policy.return_value = {"Policy": '{"Statement":[]}'}
            client.get_bucket_acl.return_value = {"Grants": []}
            result = module.handler({"detail": {"requestParameters": {"bucketName": "lab-bucket"}}}, None)
            client.put_public_access_block.assert_called_once()
            self.assertEqual(result["statusCode"], 200)

class SecurityGroupPlaybookTests(unittest.TestCase):
    def test_missing_group_returns_400(self):
        module = load_module("sg_playbook", "sg_open_ingress_playbook.py")
        with patch.object(module, "ec2"):
            result = module.handler({"detail": {"requestParameters": {}}}, None)
        self.assertEqual(result["statusCode"], 400)

    def test_public_ssh_rule_is_revoked(self):
        module = load_module("sg_playbook", "sg_open_ingress_playbook.py")
        with patch.object(module, "ec2") as client:
            client.describe_security_groups.return_value = {"SecurityGroups": [{
                "IpPermissions": [{
                    "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []
                }]
            }]}
            result = module.handler({"detail": {"requestParameters": {"groupId": "sg-test"}}}, None)
            client.revoke_security_group_ingress.assert_called_once()
            self.assertEqual(result["statusCode"], 200)

    def test_public_http_rule_is_not_revoked(self):
        module = load_module("sg_playbook", "sg_open_ingress_playbook.py")
        with patch.object(module, "ec2") as client:
            client.describe_security_groups.return_value = {"SecurityGroups": [{
                "IpPermissions": [{
                    "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []
                }]
            }]}
            result = module.handler({"detail": {"requestParameters": {"groupId": "sg-test"}}}, None)
            client.revoke_security_group_ingress.assert_not_called()
            self.assertEqual(result["statusCode"], 200)

if __name__ == "__main__":
    unittest.main()
