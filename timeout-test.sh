#!/usr/bin/env bash
set -eu
PR="${1:-1}"
REPO=kenil6413/pr-bot-test
SHA=$(git ls-remote "https:""//github.com/$REPO" "refs/pull/$PR/head" | cut -f1)
URL="https:""//github.com/torvalds/linux.git"
cat > overrides-timeout.json <<JSON
{"containerOverrides":[{"name":"scanner","environment":[
{"name":"REPO","value":"$REPO"},
{"name":"CLONE_URL","value":"$URL"},
{"name":"COMMIT_SHA","value":"$SHA"},
{"name":"PR_NUMBER","value":"$PR"},
{"name":"SCAN_TIMEOUT_SECONDS","value":"20"}]}]}
JSON
aws ecs run-task --cluster pr-security-bot --task-definition pr-scanner --launch-type FARGATE \
  --network-configuration 'awsvpcConfiguration={subnets=[subnet-0b184239e323353a5],securityGroups=[sg-025d6993e1faa9c8c],assignPublicIp=ENABLED}' \
  --overrides file://overrides-timeout.json --query 'tasks[0].taskArn' --output text
echo "Started a scan with a 20 s limit for PR $PR at commit $SHA"
