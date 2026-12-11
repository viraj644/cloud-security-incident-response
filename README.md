# Cloud Security Incident Response Runbook

## Introduction

This project is a small AWS security lab for responding to common cloud configuration problems. The main example is an S3 bucket that becomes public. It also includes a playbook for a security group that allows sensitive ports from the internet.

## Project files

- `incident-response-stack.yaml` – CloudFormation template for creating the lab resources.
- `playbooks/alert_suspicious_calls.py` – Lambda code that sends an SNS message for selected API activity.
- `playbooks/s3_public_exposure_playbook.py` – playbook to block public access to the lab bucket.
- `playbooks/sg_open_ingress_playbook.py` – playbook to remove public access to selected sensitive ports.
- `tests/test_playbooks.py` – local tests that use mocked AWS clients.
- `docs/runbook.md` – incident response steps, manual procedures and testing instructions.
- `docs/runbook.pdf` – PDF copy of the runbook.

## How it works

CloudTrail records API activity. EventBridge checks for selected events and invokes the related Lambda function. The alert function sends a notification through SNS. The remediation functions make the selected S3 or security-group change safer. The runbook explains what a responder should check if an alert or automatic action does not work.

## Requirements for an AWS test

- An AWS test account with permission to create the resources used in the template.
- AWS CLI configured with a test profile.
- An existing VPC ID for the security-group resource.
- Python 3.10 or later for running the local tests.

## Local test

From the project folder, run:

```bash
python -m unittest discover -s tests -v
```

The tests use mocked AWS clients. They check the playbook logic locally; they do not confirm that the resources work in a live AWS account.

## AWS deployment

The deployment steps and test procedure are in `docs/runbook.md`. The CloudFormation template needs an existing VPC ID and an email address for the SNS subscription. Review the template and expected resources before deploying it in a disposable test account.

The lab bucket is intentionally configured with bucket-level Block Public Access disabled so the exercise can demonstrate the response. It is not made public automatically. Do not upload real data, and do not weaken account-level or organization-level security controls.

Example commands:

```bash
aws cloudformation validate-template --template-body file://incident-response-stack.yaml

aws cloudformation deploy \
  --template-file incident-response-stack.yaml \
  --stack-name cloud-ir-lab \
  --capabilities CAPABILITY_IAM \
  --parameter-overrides AlertEmail=you@example.com VpcId=vpc-xxxxxxxx
```

Replace the example email and VPC ID with values from your test environment. Confirm the SNS email subscription. After testing, remove the stack with:

```bash
aws cloudformation delete-stack --stack-name cloud-ir-lab
```

## Current test status

The local mocked test suite has 5 passing tests. A live AWS deployment has not been completed or verified. Add only genuine screenshots from your own AWS test to `docs/screenshots/` if you perform the deployment.

Do not commit AWS keys, passwords, account details or real incident data.
