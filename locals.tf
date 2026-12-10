locals {
  # directory containing certificate info JSON files and csrs subdirectory, which can be
  # overridden so that CAs deployed from the same Terraform configuration use separate directories
  cert_info_path = var.cert_info_path == "" ? "${path.cwd}/certs/${var.env}" : trimsuffix(var.cert_info_path, "/")

  runtime = coalesce(var.runtime, format("python%s", regex("^\\d+\\.\\d+", file("${path.module}/python-version"))))

  # external bucket for CRL / CA certificate publication: either created by this
  # deployment or an existing bucket shared with another CA deployment in the account
  external_s3_bucket_name        = var.external_s3_bucket_name == "" ? module.external_s3[0].s3_bucket_name : data.aws_s3_bucket.external[0].bucket
  external_s3_bucket_arn         = var.external_s3_bucket_name == "" ? module.external_s3[0].s3_bucket_arn : data.aws_s3_bucket.external[0].arn
  external_s3_bucket_domain_name = var.external_s3_bucket_name == "" ? module.external_s3[0].s3_bucket_domain_name : data.aws_s3_bucket.external[0].bucket_domain_name

  # Slack OAuth token secret: either created by this deployment, or an existing secret shared
  # with another CA deployment in the same AWS account and region
  slack_secret_arn  = var.existing_slack_secret_name == "" ? one(module.slack_secret[*].secret_arn) : one(data.aws_secretsmanager_secret.shared_slack[*].arn)
  slack_secret_name = var.existing_slack_secret_name == "" ? one(module.slack_secret[*].secret_name) : var.existing_slack_secret_name

  # KMS key encrypting a shared Slack secret, which the notify Lambda needs to decrypt it.
  # Null for a secret created by this deployment, or one encrypted with an AWS managed key
  slack_secret_kms_key_arn = var.existing_slack_secret_name == "" ? null : one(data.aws_secretsmanager_secret.shared_slack[*].kms_key_id)

  create_root_ca_function_name    = "create-root-ca"
  create_issuing_ca_function_name = "create-issuing-ca"
  root_ca_crl_function_name       = "root-ca-crl"
  issuing_ca_crl_function_name    = "issuing-ca-crl"
  tls_cert_function_name          = "tls-cert"
  expiry_function_name            = "expiry"
  notify_function_name            = "notify"
}
