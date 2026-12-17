#!/usr/bin/env bash
# Template deployment script for the AWS Lambda notification bridge.
# Load variables from .env (S3_BUCKET, GH_REPO, GH_BRANCH, LAMBDA_FUNCTION_NAME, AWS_REGION).
set -euo pipefail

: "${AWS_REGION:?Set AWS_REGION (e.g. us-east-1)}"
: "${LAMBDA_FUNCTION_NAME:?Set LAMBDA_FUNCTION_NAME}"
: "${S3_BUCKET:?Set S3_BUCKET}"
: "${GH_REPO:?Set GH_REPO (owner/repo)}"
: "${LAMBDA_ROLE_ARN:?Set LAMBDA_ROLE_ARN (your IAM execution role ARN)}"

[[ "$AWS_REGION" =~ ^[a-z0-9-]+$ ]] || { echo "Invalid AWS_REGION" >&2; exit 2; }
[[ "$LAMBDA_FUNCTION_NAME" =~ ^[A-Za-z0-9_-]{1,64}$ ]] || { echo "Invalid LAMBDA_FUNCTION_NAME" >&2; exit 2; }

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/phone_bridge/lambda_bridge"
cp "$HERE/__init__.py" "$HERE/handler.py" "$HERE/redact.py" "$WORK/phone_bridge/lambda_bridge/"
touch "$WORK/phone_bridge/__init__.py"

(cd "$WORK" && python3 -c "
import os, zipfile
with zipfile.ZipFile('function.zip', 'w', zipfile.ZIP_DEFLATED) as z:
    for root, _, files in os.walk('phone_bridge'):
        for fn in files:
            p = os.path.join(root, fn)
            z.write(p, p)
")

aws lambda update-function-code \
  --region "$AWS_REGION" \
  --function-name "$LAMBDA_FUNCTION_NAME" \
  --zip-file "fileb://$WORK/function.zip"
