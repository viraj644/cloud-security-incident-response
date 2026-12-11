# Cloud Security Incident Response Runbook

## 1. Purpose

This runbook describes how to respond to suspicious changes in an AWS environment. The main scenario is accidental public exposure of an Amazon S3 bucket. A second automated playbook handles security groups that expose sensitive ports to the whole internet.

The lab is for learning only. It deliberately creates a test bucket with bucket-level public access blocking disabled. Do not upload personal, confidential or business data to this bucket.

## 2. Scope and assumptions

The environment uses AWS CloudTrail, Amazon EventBridge, AWS Lambda, Amazon SNS, Amazon S3 and Amazon EC2 security groups. CloudTrail records management API activity. EventBridge matches selected API events and invokes Lambda functions. SNS sends email notifications.

The template monitors a limited set of security-sensitive API calls. It is not a complete enterprise detection system and should not replace a security operations process, centralized logging, or an organization's approved change-management process.

## 3. Incident scenario

An identity calls `PutBucketPolicy` or `PutBucketAcl` and makes the lab S3 bucket publicly accessible. Public exposure may allow unauthorized users to list or retrieve objects, depending on the policy and object permissions.

Potential impact includes disclosure of files, privacy violations, regulatory consequences, reputational damage and additional compromise if exposed files contain credentials.

## 4. Architecture and event flow

1. CloudTrail records the AWS API call.
2. EventBridge receives the CloudTrail event and checks its event pattern.
3. The alert Lambda publishes the event summary to the SNS topic.
4. For a change to the lab bucket, the S3 playbook enables all four S3 Block Public Access settings and makes the bucket ACL private.
5. For a public ingress rule on a sensitive port in the lab security group, the security-group playbook removes the public IPv4 or IPv6 CIDR rule.
6. The responder reviews the alert, confirms the action and documents the incident.

## 5. NIST incident response lifecycle

### Preparation

- Keep the runbook, escalation contacts and asset inventory current.
- Restrict access to the AWS account and use MFA for privileged users.
- Use a dedicated sandbox account for this exercise.
- Confirm that CloudTrail logging, EventBridge rules, Lambda permissions and SNS email subscription are active.
- Review Lambda permissions and CloudFormation changes before deployment.

### Detection and analysis

- Review the SNS alert and identify the event name, principal, source IP, time, region and request parameters.
- In CloudTrail Event history, locate the same API event.
- Confirm the affected bucket or security group and determine whether the change was authorized.
- Review nearby activity by the same identity, including sign-in activity and other configuration changes.
- Preserve relevant logs and policy details before making manual changes where possible.

### Containment

- Allow the automatic playbook to run for the lab resources.
- For an S3 exposure, enable all four bucket-level Block Public Access settings and remove public ACL grants.
- For a sensitive security-group port, remove only the internet-wide IPv4/IPv6 ingress entries.
- If the automation does not work, use the manual procedures in Section 8.
- If a real account is affected, follow the organization's approval and escalation process before disruptive changes.

### Eradication

- Identify and remove the unsafe bucket policy statement or ACL grant.
- Identify the identity and credentials used to make the change.
- If credentials may be compromised, disable or rotate them according to the organization's identity-response process.
- Review IAM policies and remove unnecessary privileges.
- Check for persistence or additional unauthorized changes.

### Recovery

- Confirm the bucket is no longer publicly accessible.
- Restore only the approved access policy and security-group rules.
- Validate application access from an authorized identity.
- Monitor CloudTrail and alerts for repeated suspicious changes.
- Obtain the resource owner's approval before returning the resource to normal service.

### Post-incident activity

- Record the timeline, affected resources, evidence, actions and outcome.
- Identify why the misconfiguration was possible.
- Improve preventive controls, permissions, alert rules and testing.
- Update this runbook after lessons learned.

## 6. Automated playbooks

### Playbook 1: S3 public exposure

Trigger: `PutBucketPolicy` or `PutBucketAcl` for the lab bucket.

Action:
- Read the current bucket policy and write it to the Lambda log as evidence.
- Enable `BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy` and `RestrictPublicBuckets`.
- Set the bucket ACL to private.
- Return a result to the Lambda execution log.

### Playbook 2: Open security-group ingress

Trigger: `AuthorizeSecurityGroupIngress` for the lab security group.

Action:
- Read the security group ingress permissions.
- Find rules that expose sensitive ports (22, 3389, 3306, 5432, 1433, 6379 or 27017) to `0.0.0.0/0` or `::/0`.
- Revoke only those public CIDR entries.
- Leave unrelated ports and non-public source ranges unchanged.

The playbooks are intentionally limited to the lab resources and common patterns. A production implementation should add approval gates, stronger evidence storage, notifications for remediation results, retry handling and broader tests.

## 7. Manual intervention procedures

### If an S3 playbook fails

1. Open the AWS S3 console and select the lab bucket.
2. Open Permissions.
3. Under Block public access, choose Edit and enable all four settings.
4. Save the change.
5. Review the bucket policy. Remove any statement that grants access to `Principal: "*"` unless it is explicitly approved.
6. Review the ACL and remove public access grants.
7. Check whether object-level ACLs or access points also create exposure.
8. Use an unauthenticated test only with a harmless test object. Confirm that unauthorized access is denied.
9. Record the actions and investigate the identity that made the original change.

### If the security-group playbook fails

1. Open the EC2 console and select Security Groups.
2. Find the security group ID shown in the alert.
3. Review inbound rules.
4. Remove any rule exposing a sensitive port to `0.0.0.0/0` or `::/0`.
5. Do not remove approved application traffic without checking with the service owner.
6. Save the rules and verify that the intended service still works from approved networks.
7. Record the change and investigate the source identity.

### If alerts are not received

1. Confirm the SNS email subscription was accepted.
2. Check the Lambda function's CloudWatch logs.
3. Check the EventBridge rule is enabled and its event pattern matches the CloudTrail event.
4. Confirm the Lambda resource permission allows EventBridge invocation.
5. Confirm CloudTrail is logging management events.
6. Check the Lambda execution role has `sns:Publish` permission to the correct topic.

## 8. Deployment procedure

Requirements: AWS CLI configured, permissions to create the listed AWS resources, an existing VPC ID and an email address that can confirm the SNS subscription.

1. Download or clone this repository.
2. Open a terminal in the repository folder.
3. Validate the template:

   `aws cloudformation validate-template --template-body file://incident-response-stack.yaml`

4. Deploy the stack:

   `aws cloudformation deploy --template-file incident-response-stack.yaml --stack-name cloud-ir-lab --capabilities CAPABILITY_IAM --parameter-overrides AlertEmail=you@example.com VpcId=vpc-xxxxxxxx`

5. Replace the example email and VPC ID with your own values.
6. Open the email inbox and confirm the SNS subscription.
7. In CloudFormation, wait until the stack status is `CREATE_COMPLETE`.
8. Open the Outputs tab and note the lab bucket name and security group ID.

CloudTrail event delivery is not instantaneous. Allow several minutes for events to reach EventBridge. IAM global service events are generally recorded in the region where the event occurs; deploy and test in a consistent region and check CloudTrail Event history if an event is not seen.

## 9. Test procedure

Perform these steps only in a disposable learning account.

### Test the alert

1. In the AWS console, open the lab S3 bucket.
2. Make a harmless bucket-level policy or ACL change in the lab bucket.
3. Wait for CloudTrail and EventBridge delivery.
4. Confirm an alert email arrives from SNS.
5. Review the alert details and the Lambda CloudWatch log.

### Test S3 containment

1. Use a harmless test object only.
2. Temporarily apply a test public-read policy to the lab bucket only if the account's organization policy permits it.
3. Wait for the S3 playbook to run.
4. Confirm all four Block Public Access settings are enabled.
5. Confirm the bucket ACL is private.
6. Confirm anonymous access is denied. Do not use real or sensitive files for this test.

Account-level S3 Block Public Access settings may prevent the test policy from being applied. Do not weaken organization-wide or account-wide protections to make this exercise work.

### Test security-group containment

1. Open the lab security group.
2. Add an inbound SSH rule from `0.0.0.0/0` only if permitted by your sandbox policy.
3. Wait for the playbook to run.
4. Refresh inbound rules and confirm the public SSH rule has been removed.
5. Confirm unrelated rules have not been changed.

## 10. Verification and evidence

For your assignment submission, capture genuine screenshots of:
- CloudFormation stack status and Outputs.
- SNS alert email.
- Lambda execution log showing the remediation result.
- S3 Block Public Access settings after containment.
- Security-group inbound rules after containment, if tested.

Place screenshots in `docs/screenshots/`. Hide account IDs, personal email addresses, public IPs and other sensitive information before publishing screenshots. Do not create or claim screenshots for tests you did not perform.

## 11. Limitations and safety

- This is a learning lab, not a production-ready security product.
- The S3 playbook is scoped to the bucket created by this template through its EventBridge rule.
- The security-group playbook is scoped to the lab security group.
- CloudTrail and EventBridge delivery can be delayed.
- The template uses IAM permissions that should be reviewed and narrowed further for a production environment.
- A Lambda function can fail because of permissions, throttling, malformed events or service errors. Always verify the actual resource state.
- Do not store real company data in the intentionally less-protected lab bucket.

## 12. Cleanup

When testing is complete, delete the CloudFormation stack:

`aws cloudformation delete-stack --stack-name cloud-ir-lab`

Wait for deletion to finish. Check the AWS console for any resources that could not be deleted. Keep only the evidence and source files needed for the assignment.
