# PR Security Bot

An automated security check for every GitHub pull request, built on AWS.
When a pull request is opened or updated, the bot clones that exact commit into an isolated Fargate container and scans it with [Bandit](https://bandit.readthedocs.io/), a static analysis (SAST) tool for Python. It then posts the result on the PR as a green or red status check, with a comment that lists the findings and links to the full report. **A PR fails if Bandit finds any HIGH-severity issue.**

CS6620 Fundamentals of Cloud Computing, Group 25: Kenil Jitendrakumar Patel and Deeyan Kartik Vadwala.

---

## Architecture

```mermaid
flowchart LR
  subgraph req["Request path"]
    GH["GitHub PR<br/>opened or updated"] -->|signed webhook| APIGW["API Gateway<br/>POST /webhook"]
    APIGW --> WL["Webhook Lambda<br/>verify, dedupe"]
    WL -->|ecs:RunTask| FG["ECS Fargate<br/>Bandit scan"]
  end
  subgraph res["Result and failure path"]
    FG -->|report.json| S3[("S3 reports<br/>repo / pr / sha")]
    S3 -.->|ObjectCreated| RL["Results Lambda<br/>posts the result"]
    FG -.->|task STOPPED| EB["EventBridge"]
    EB -.-> RL
    RL -->|status + comment| GH2["GitHub PR"]
  end
  subgraph sup["Supporting services"]
    SM["Secrets Manager<br/>webhook secret, GitHub token"]
    DDB[("DynamoDB<br/>dedupe, scan history")]
    ECR["Amazon ECR<br/>scanner image"]
    CW["CloudWatch<br/>logs, metrics, alarms, dashboard"]
  end
  SM -.- WL
  SM -.- RL
  DDB -.- WL
  DDB -.- RL
  ECR -.-> FG
```

Solid arrows are direct calls and dashed arrows are event triggers. Every resource is defined in Terraform, with remote state in a versioned S3 bucket.

**What happens on a push:**

1. GitHub sends a signed `pull_request` webhook to API Gateway.
2. The **webhook Lambda** checks the HMAC-SHA256 signature, ignores events other than PR `opened`, `synchronize` and `reopened`, and refuses repositories that aren't on the allowlist. It then claims `repo#sha` in DynamoDB with a conditional write, so a commit is never scanned twice. Finally it marks the commit *pending* on GitHub and starts one Fargate task.
3. The **scanner** clones the commit, runs Bandit, and writes `reports/<owner_repo>/<pr>/<sha>/report.json` to a private S3 bucket.
4. The new report triggers the **results Lambda**. It sets the check to success or failure, posts the findings as a comment with a pre-signed report link valid for 1 hour, updates DynamoDB, and emits CloudWatch metrics.
5. If the scan crashes, or the task stops before the scanner runs (for example, the image can't be pulled), no report is written. Instead, **EventBridge** sees the task stop without a clean exit (code 0), and the results Lambda posts a "scan failed, push again to retry" comment and an `error` status. If ECS refuses to start the task at all, the webhook Lambda records the error in DynamoDB and sets an `error` status itself. A later push can then retry that commit.

The GitHub token lives only in Secrets Manager and the two Lambdas. The container that handles untrusted PR code never sees it.

---

## Repository layout

```
.
├── lambda/
│   └── handler.py            Webhook Lambda: signature check, event filter, repo allowlist,
│                             DynamoDB dedupe, pending status, ECS RunTask
├── lambda_results/
│   └── handler.py            Results Lambda: S3 trigger posts PASS/FAIL status and comment;
│                             EventBridge trigger posts the "scan failed" notice; EMF metrics
├── scanner/
│   ├── Dockerfile            python:3.12-slim + git, runs as a non-root user
│   ├── requirements.txt      Pinned bandit and boto3
│   └── scan.py               Clone at SHA, run Bandit, decide PASS/FAIL, upload report.json
├── terraform/
│   ├── providers.tf          AWS provider, S3 backend, LabRole, default VPC subnets
│   ├── event_side.tf         Secrets Manager secret, webhook Lambda, HTTP API, alarm
│   ├── scanner_side.tf       ECR, ECS cluster, task definition, egress-only security group,
│   │                         reports bucket settings
│   ├── results_side.tf       DynamoDB table, results Lambda, S3 notification,
│   │                         EventBridge rule, alarms, CloudWatch dashboard
│   └── terraform.tfvars      Test repository and the placeholder-scanner switch
├── SCANNER_CONTRACT.md       Interface between the webhook Lambda and the scanner container
├── push_image.sh             Build the scanner image (linux/amd64) and push it to ECR
├── send_test.sh              Send unsigned, forged and irrelevant webhooks to the endpoint
├── failure-test.sh           Start a scan that is guaranteed to fail, to test failure handling
└── overrides*.json           Environment overrides for starting scans by hand with aws ecs run-task
```

---

## Deploying

### Prerequisites

- An AWS Academy Learner Lab session, with its credentials copied into `~/.aws/credentials`
- AWS CLI v2, Terraform 1.10 or later, Docker, Git, and `openssl`
- A Bash shell. On Windows, use Git Bash.
- A GitHub repository to scan (ours is `kenil6413/pr-bot-test`), and a **fine-grained personal access token** limited to that repository with these permissions:
  - *Commit statuses*: Read and write
  - *Pull requests*: Read and write

Everything deploys to `us-east-1`.

### 1. Create the two buckets with the CLI

Terraform doesn't create two buckets. The state bucket has to exist before `terraform init`. The reports bucket can't be created by Terraform because of a Learner Lab restriction (see [Learner Lab notes](#learner-lab-notes)).

```bash
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)

# Terraform state: private and versioned
aws s3api create-bucket --bucket pr-bot-tfstate-$ACCOUNT --region us-east-1
aws s3api put-bucket-versioning --bucket pr-bot-tfstate-$ACCOUNT \
  --versioning-configuration Status=Enabled
aws s3api put-public-access-block --bucket pr-bot-tfstate-$ACCOUNT \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true

# Scan reports. Terraform then adds the public access block, versioning and the Lambda trigger.
aws s3api create-bucket --bucket pr-bot-reports-$ACCOUNT --region us-east-1
```

If you deploy to a different account, change the `bucket` in the `backend "s3"` block of [terraform/providers.tf](terraform/providers.tf) to `pr-bot-tfstate-<your-account-id>`. Terraform backends can't read variables.

### 2. Configure and apply Terraform

Set your repository in [terraform/terraform.tfvars](terraform/terraform.tfvars):

```hcl
github_repo             = "owner/repo"
use_placeholder_scanner = false   # true runs an Alpine echo container instead of the real scanner
```

Then:

```bash
cd terraform
terraform init
terraform apply
```

The outputs include `webhook_url`, `ecr_repository_url`, `report_bucket`, `dashboard` and `run_task_test_command`.

### 3. Set the secret

Terraform creates the secret `pr-security-bot/github` but never its value, so the value stays out of code and Terraform state. Generate a webhook secret and store it together with the GitHub token:

```bash
WEBHOOK_SECRET=$(openssl rand -hex 32)
echo "$WEBHOOK_SECRET"   # you will paste this into GitHub in step 5

aws secretsmanager put-secret-value --secret-id pr-security-bot/github \
  --secret-string "{\"webhook_secret\":\"$WEBHOOK_SECRET\",\"github_token\":\"<your-fine-grained-token>\"}"
```

### 4. Build and push the scanner image

```bash
./push_image.sh scanner
```

The script logs Docker in to ECR, builds the image for `linux/amd64` (the Fargate task is x86_64), and pushes `pr-scanner:latest`. Run it soon after refreshing your Learner Lab credentials, because the ECR login expires with them.

### 5. Configure the GitHub webhook

In the test repository, open **Settings → Webhooks → Add webhook** and set:

| Field | Value |
|---|---|
| Payload URL | `terraform output -raw webhook_url` |
| Content type | `application/json` |
| Secret | the `WEBHOOK_SECRET` from step 3 |
| Events | *Let me select individual events* → **Pull requests** only |

GitHub sends a `ping` straight away. A green tick under **Recent Deliveries** (HTTP 200, `pong`) means the signature check passed.

---

## Testing

### Webhook security: `send_test.sh`

```bash
./send_test.sh "$(terraform -chdir=terraform output -raw webhook_url)" "$WEBHOOK_SECRET"
```

| Request | Expected |
|---|---|
| No signature | `401` |
| Signed with the wrong secret | `401` |
| Valid signature, `issues` event | `200 ignored` |
| Valid signature, repository not on the allowlist | `403` |

### End-to-end: push to the test PRs

The test repository has a clean PR (#1) and a PR with known vulnerabilities (#2). Push a commit to either PR, or close and reopen it:

- **PR #1** gets a green `pr-security-bot` check and a **PASS** comment.
- **PR #2** gets a red check and a **FAIL** comment listing B602 (`shell=True` with user input) and B324 (weak MD5 hash).

To test duplicate handling, click **Redeliver** on a processed delivery under **Settings → Webhooks → Recent Deliveries**. The response should be `commit already scanned or in progress`, and no second task should start.

### Failure handling: `failure-test.sh`

```bash
./failure-test.sh 1
```

This starts a scan for PR #1 whose clone URL points to a repository that doesn't exist. The task exits with code 1, EventBridge catches it, and the PR gets a **"scan failed, push again to retry"** comment and an `error` status. The `pr-bot-scan-errors` alarm also fires.

`failure-test.sh` hard-codes our subnet and security group IDs. In another account, replace them with the values from `terraform output run_task_test_command`.

### Manual scans and local runs

Start a scan without the webhook by using the command Terraform prints. It reads `overrides.json`; swap in `overrides-clean.json` or `overrides-vuln.json` to scan a different commit:

```bash
eval "$(terraform -chdir=terraform output -raw run_task_test_command)"
```

Run the scanner locally without uploading anything:

```bash
docker build -t pr-scanner scanner
docker run --rm -e SKIP_UPLOAD=1 -e REPO=kenil6413/pr-bot-test \
  -e CLONE_URL=https://github.com/kenil6413/pr-bot-test.git \
  -e COMMIT_SHA=<sha> -e PR_NUMBER=1 pr-scanner
```

### Observability

- **Dashboard:** CloudWatch → Dashboards → `pr-security-bot`. It shows PASS/FAIL/ERROR counts, scan success rate, push-to-result time, webhook Lambda metrics, and recent webhook decisions.
- **Alarms:** `pr-bot-webhook-errors`, `pr-bot-results-errors`, `pr-bot-scan-errors`
- **Logs:** `/aws/lambda/pr-bot-webhook`, `/aws/lambda/pr-bot-results`, `/ecs/pr-scanner`
- **Scan history:** DynamoDB table `pr-bot-scans`, one item per `repo#sha`, kept for 30 days

### Results (Milestone 2)

| Metric | Target | Result |
|---|---|---|
| Webhook acknowledgement | under 10 s | about 1.1 s |
| Push to result posted on PR | under 3 min | 28.4 s and 29.9 s |
| Bandit analysis time | – | 0.4 to 0.5 s |
| Clean / vulnerable test PR | PASS / FAIL | PASS / FAIL |
| Invalid or irrelevant webhooks | rejected or ignored | 4 of 4 |
| Redelivered webhook | not rescanned | skipped |

---

## Learner Lab notes

- **LabRole only.** Learner Lab doesn't allow custom IAM roles, so both Lambdas and the Fargate task (execution role and task role) use the existing `LabRole`. We limit access in other ways: the webhook signature check, the repository allowlist, and a GitHub token scoped to one repository. In production, each component would get its own least-privilege role.
- **SCP workaround.** The lab's service control policy denies `s3:GetBucketObjectLockConfiguration`, which Terraform's `aws_s3_bucket` resource calls. So the reports bucket is created with the CLI, and Terraform manages only its public access block, versioning and event notification. It refers to the bucket by name (`pr-bot-reports-<account-id>`).
- **Session expiry.** Lab credentials expire after a few hours. When they do, copy the new credentials into `~/.aws/credentials`, and run `push_image.sh` again if you need a fresh ECR login. If a session expires during `terraform apply`, the state lock can be left behind. Clear it with `terraform force-unlock <lock-id>`.
- **No NAT Gateway.** The scanner runs in the default VPC's public subnets with a public IP and a security group that allows **no inbound traffic and outbound HTTPS only**. This avoids paying hourly for a NAT Gateway. A production deployment would use private subnets with VPC endpoints.
- **Cost when idle.** Nothing runs between PRs. Lambda, Fargate and DynamoDB (on-demand) are billed per use, Container Insights is turned off, and logs are kept for 7 days.

---

## Who built what

| | |
|---|---|
| **Kenil Patel** | Event side and results side: webhook Lambda, API Gateway, Secrets Manager, DynamoDB dedupe, results Lambda, EventBridge failure handling, CloudWatch metrics, alarms and dashboard |
| **Deeyan Vadwala** | Scanner side: Docker image, Bandit scanner, ECR, ECS Fargate task definition, security group, S3 reports |
| **Both** | Terraform setup and remote state, end-to-end testing |

---

## Tools used

- **AWS:** API Gateway (HTTP API), Lambda (Python 3.12), ECS Fargate, ECR, S3, DynamoDB, EventBridge, Secrets Manager, CloudWatch
- **Infrastructure as code:** Terraform with the `hashicorp/aws` and `hashicorp/archive` providers
- **Scanner:** Docker, Bandit 1.7.10, boto3
- **Testing:** Bash, curl, openssl, and a GitHub test repository
- **AI assistance:** Claude Code (Anthropic) was used to help write and review code and documentation, including this README. The team reviewed, deployed and tested everything.

---

## Clean-up

Destroy the Terraform-managed resources first, while the state bucket still exists:

```bash
cd terraform
terraform destroy
```

This removes both Lambdas, API Gateway, ECS and ECR (including its images), DynamoDB, EventBridge, the alarms and dashboard, and the secret (deleted immediately, with no recovery window).

Then delete the two buckets created with the CLI. Both are versioned, so every object version has to be deleted before the bucket can be removed. The simplest way is to use the S3 console's **Empty** button and then **Delete**. The CLI equivalent is:

```bash
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
for B in pr-bot-reports-$ACCOUNT pr-bot-tfstate-$ACCOUNT; do
  aws s3api delete-objects --bucket "$B" --delete "$(aws s3api list-object-versions --bucket "$B" \
    --query '{Objects: [Versions, DeleteMarkers][][].{Key: Key, VersionId: VersionId}}' --output json)"
  aws s3api delete-bucket --bucket "$B"
done
```

If a bucket is already empty, `delete-objects` reports an error. You can ignore it, because `delete-bucket` still runs.

Finally, delete the webhook from the GitHub repository and revoke the personal access token.
