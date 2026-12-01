#!/usr/bin/env bash
# Starts a scan that is guaranteed to fail (clone URL points to a repo that doesn't exist),
# to demonstrate EventBridge failure handling. Usage: ./failure-test.sh <pr-number>
set -eu
PR="${1:-1}"
REPO=kenil6413/pr-bot-test
SHA=$(git ls-remote "https:""//github.com/$REPO" "refs/pull/$PR/head" | cut -f1)
BAD_URL="https:""//github.com/$REPO-does-not-exist.git"
cat > overrides-fail.json <<JSON
{"containerOverrides":[{"name":"scanner","environment":[
{"name":"REPO","value":"$REPO"},
{"name":"CLONE_URL","value":"$BAD_URL"},
{"name":"COMMIT_SHA","value":"$SHA"},
{"name":"PR_NUMBER","value":"$PR"}]}]}
JSON
aws ecs run-task --cluster pr-security-bot --task-definition pr-scanner --launch-type FARGATE \
  --network-configuration 'awsvpcConfiguration={subnets=[subnet-0b184239e323353a5],securityGroups=[sg-025d6993e1faa9c8c],assignPublicIp=ENABLED}' \
  --overrides file://overrides-fail.json --query 'tasks[0].taskArn' --output text
echo "Started a deliberately failing scan for PR $PR at commit $SHA"
