#!/usr/bin/env bash
# Launch the ThreatHunt-GPT API on EC2 in us-east-2.
#
# Started from the AWS Console-to-Code export of the console launch, then
# cleaned up: latest Amazon Linux 2023 AMI instead of a fixed ID, an
# encrypted root volume, standard CPU credits (no surprise burst charges),
# and a security group that is created once with only TCP 8000 open.
#
# One-time prerequisites, all in us-east-2 / IAM:
#   - SSM SecureString parameter /threathunt-gpt/prod/groq-api-key
#   - SSM SecureString parameter /threathunt-gpt/prod/api-keys
#     (contents: the hashed-keys JSON produced by scripts/manage_keys.py;
#      see scripts/prod_smoke.py docstring for the one-time upload command)
#   - IAM role + instance profile "threathunt-ec2-role" with the inline
#     policy at deploy/iam-policy.json: ssm:GetParameter on both parameters
#     above, kms:Decrypt on the KMS key that encrypts them, and the four
#     logs:* actions needed to ship stderr to CloudWatch (log group
#     /threathunt/api)
#
# Usage: ./deploy/launch-ec2.sh            (t3.small)
#        INSTANCE_TYPE=t3.micro ./deploy/launch-ec2.sh
set -euo pipefail

export AWS_DEFAULT_REGION=us-east-2   # the account's SCP denies other regions
INSTANCE_TYPE=${INSTANCE_TYPE:-t3.small}
SG_NAME=threathunt-api-sg
INSTANCE_PROFILE=threathunt-ec2-role
HERE=$(cd "$(dirname "$0")" && pwd)

VPC_ID=$(aws ec2 describe-vpcs --filters Name=is-default,Values=true \
  --query 'Vpcs[0].VpcId' --output text)

# Security group: reuse it if it exists, otherwise create it with one rule.
SG_ID=$(aws ec2 describe-security-groups \
  --filters "Name=group-name,Values=$SG_NAME" "Name=vpc-id,Values=$VPC_ID" \
  --query 'SecurityGroups[0].GroupId' --output text)
if [ "$SG_ID" = "None" ]; then
  SG_ID=$(aws ec2 create-security-group --group-name "$SG_NAME" \
    --description "ThreatHunt-GPT API: TCP 8000 only" --vpc-id "$VPC_ID" \
    --query GroupId --output text)
  aws ec2 authorize-security-group-ingress --group-id "$SG_ID" \
    --protocol tcp --port 8000 --cidr 0.0.0.0/0
fi

INSTANCE_ID=$(aws ec2 run-instances \
  --image-id resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 \
  --instance-type "$INSTANCE_TYPE" \
  --user-data "file://$HERE/user-data.sh" \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":20,"VolumeType":"gp3","Encrypted":true,"DeleteOnTermination":true}}]' \
  --network-interfaces "[{\"AssociatePublicIpAddress\":true,\"DeviceIndex\":0,\"Groups\":[\"$SG_ID\"]}]" \
  --credit-specification CpuCredits=standard \
  --iam-instance-profile "Name=$INSTANCE_PROFILE" \
  --metadata-options HttpEndpoint=enabled,HttpTokens=required,HttpPutResponseHopLimit=2 \
  --tag-specifications 'ResourceType=instance,Tags=[{Key=Name,Value=threathunt-api}]' \
  --query 'Instances[0].InstanceId' --output text)

echo "launched $INSTANCE_ID, waiting for it to run..."
aws ec2 wait instance-running --instance-ids "$INSTANCE_ID"
IP=$(aws ec2 describe-instances --instance-ids "$INSTANCE_ID" \
  --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)
echo "public IP: $IP"
echo "the container needs ~5 minutes; then: curl http://$IP:8000/health"
