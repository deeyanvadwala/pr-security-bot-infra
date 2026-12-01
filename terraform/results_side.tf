# ============ RESULTS, RELIABILITY & OBSERVABILITY (Phase 5) ============
# S3 report -> results Lambda -> GitHub status + PR comment
# ECS task STOPPED (failed) -> EventBridge -> results Lambda -> "scan failed" comment
# DynamoDB scan history (dedupe + results), CloudWatch custom metrics + dashboard

resource "aws_dynamodb_table" "scans" {
  name         = "pr-bot-scans"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"

  attribute {
    name = "pk"
    type = "S"
  }

  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }
}

data "archive_file" "results" {
  type        = "zip"
  source_file = "${path.module}/../lambda_results/handler.py"
  output_path = "${path.module}/build/results.zip"
}

resource "aws_cloudwatch_log_group" "results" {
  name              = "/aws/lambda/pr-bot-results"
  retention_in_days = 7
}

resource "aws_lambda_function" "results" {
  function_name    = "pr-bot-results"
  role             = data.aws_iam_role.lab.arn
  runtime          = "python3.12"
  handler          = "handler.handler"
  filename         = data.archive_file.results.output_path
  source_code_hash = data.archive_file.results.output_base64sha256
  timeout          = 30

  environment {
    variables = {
      SECRET_ID  = aws_secretsmanager_secret.bot.name
      TABLE_NAME = aws_dynamodb_table.scans.name
    }
  }

  depends_on = [aws_cloudwatch_log_group.results]
}

# --- Trigger 1: report.json created in the reports bucket ---
resource "aws_lambda_permission" "s3" {
  statement_id  = "AllowS3Invoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.results.function_name
  principal     = "s3.amazonaws.com"
  source_arn    = "arn:aws:s3:::${local.report_bucket}"
}

resource "aws_s3_bucket_notification" "reports" {
  bucket = local.report_bucket

  lambda_function {
    lambda_function_arn = aws_lambda_function.results.arn
    events              = ["s3:ObjectCreated:*"]
    filter_prefix       = "reports/"
    filter_suffix       = "report.json"
  }

  depends_on = [aws_lambda_permission.s3]
}

# --- Trigger 2: a scanner task stopped (results Lambda ignores exit code 0) ---
resource "aws_cloudwatch_event_rule" "task_stopped" {
  name        = "pr-bot-scan-task-stopped"
  description = "Scanner Fargate task stopped"
  event_pattern = jsonencode({
    source        = ["aws.ecs"]
    "detail-type" = ["ECS Task State Change"]
    detail = {
      clusterArn = [aws_ecs_cluster.scanner.arn]
      lastStatus = ["STOPPED"]
    }
  })
}

resource "aws_cloudwatch_event_target" "results" {
  rule = aws_cloudwatch_event_rule.task_stopped.name
  arn  = aws_lambda_function.results.arn
}

resource "aws_lambda_permission" "events" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.results.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.task_stopped.arn
}

# --- Alarms ---
resource "aws_cloudwatch_metric_alarm" "results_errors" {
  alarm_name          = "pr-bot-results-errors"
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.results.function_name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
}

resource "aws_cloudwatch_metric_alarm" "scan_errors" {
  alarm_name          = "pr-bot-scan-errors"
  namespace           = "PRSecurityBot"
  metric_name         = "ScanError"
  dimensions          = { Service = "pr-security-bot" }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
}

# --- Dashboard ---
locals {
  ns  = "PRSecurityBot"
  dim = ["Service", "pr-security-bot"]
}

resource "aws_cloudwatch_dashboard" "bot" {
  dashboard_name = "pr-security-bot"
  dashboard_body = jsonencode({
    widgets = [
      {
        type = "metric", x = 0, y = 0, width = 8, height = 5
        properties = {
          title = "Scan results (selected time range)", region = "us-east-1", view = "singleValue",
          stat = "Sum", period = 300, setPeriodToTimeRange = true
          metrics = [
            concat([local.ns, "ScanPassed"], local.dim, [{ label = "PASS" }]),
            concat([local.ns, "ScanFailed"], local.dim, [{ label = "FAIL" }]),
            concat([local.ns, "ScanError"], local.dim, [{ label = "ERROR" }]),
          ]
        }
      },
      {
        type = "metric", x = 8, y = 0, width = 8, height = 5
        properties = {
          title = "Scan success rate % (target >= 95)", region = "us-east-1", view = "singleValue",
          period = 300, setPeriodToTimeRange = true
          metrics = [
            [{ expression = "100*(p+f)/(p+f+e)", label = "Success rate %", id = "rate" }],
            concat([local.ns, "ScanPassed"], local.dim, [{ id = "p", stat = "Sum", visible = false }]),
            concat([local.ns, "ScanFailed"], local.dim, [{ id = "f", stat = "Sum", visible = false }]),
            concat([local.ns, "ScanError"], local.dim, [{ id = "e", stat = "Sum", visible = false }]),
          ]
        }
      },
      {
        type = "metric", x = 16, y = 0, width = 8, height = 5
        properties = {
          title = "Push to result, seconds (target < 180)", region = "us-east-1", view = "singleValue",
          period = 300, setPeriodToTimeRange = true
          metrics = [
            concat([local.ns, "EndToEndSeconds"], local.dim, [{ stat = "Average", label = "Average" }]),
            concat([local.ns, "EndToEndSeconds"], local.dim, [{ stat = "Maximum", label = "Max" }]),
          ]
        }
      },
      {
        type = "metric", x = 0, y = 5, width = 12, height = 6
        properties = {
          title = "Scans over time", region = "us-east-1", view = "timeSeries", stat = "Sum", period = 300
          metrics = [
            concat([local.ns, "ScanPassed"], local.dim, [{ label = "PASS" }]),
            concat([local.ns, "ScanFailed"], local.dim, [{ label = "FAIL" }]),
            concat([local.ns, "ScanError"], local.dim, [{ label = "ERROR" }]),
          ]
        }
      },
      {
        type = "metric", x = 12, y = 5, width = 12, height = 6
        properties = {
          title = "Webhook Lambda", region = "us-east-1", view = "timeSeries", period = 300
          metrics = [
            ["AWS/Lambda", "Invocations", "FunctionName", aws_lambda_function.webhook.function_name, { stat = "Sum" }],
            ["AWS/Lambda", "Errors", "FunctionName", aws_lambda_function.webhook.function_name, { stat = "Sum" }],
            ["AWS/Lambda", "Duration", "FunctionName", aws_lambda_function.webhook.function_name, { stat = "p95", yAxis = "right" }],
          ]
        }
      },
      {
        type = "log", x = 0, y = 11, width = 24, height = 6
        properties = {
          title  = "Webhook decisions", region = "us-east-1", view = "table"
          query  = "SOURCE '/aws/lambda/pr-bot-webhook' | fields @timestamp, result, reason, pr, sha | filter ispresent(result) | sort @timestamp desc | limit 20"
        }
      },
    ]
  })
}

output "dashboard" {
  value = aws_cloudwatch_dashboard.bot.dashboard_name
}
