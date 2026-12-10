<!-- BEGIN_TF_DOCS -->
## Requirements

| Name | Version |
|------|---------|
| <a name="requirement_aws"></a> [aws](#requirement\_aws) | >= 6.22 |

## Providers

| Name | Version |
|------|---------|
| <a name="provider_aws"></a> [aws](#provider\_aws) | >= 6.22 |

## Modules

| Name | Source | Version |
|------|--------|---------|
| <a name="module_ca_cloudfront"></a> [ca\_cloudfront](#module\_ca\_cloudfront) | ./modules/terraform-aws-ca-cloudfront | n/a |
| <a name="module_cloudfront_certificate"></a> [cloudfront\_certificate](#module\_cloudfront\_certificate) | ./modules/terraform-aws-ca-acm | n/a |
| <a name="module_create_issuing_ca_iam"></a> [create\_issuing\_ca\_iam](#module\_create\_issuing\_ca\_iam) | ./modules/terraform-aws-ca-iam | n/a |
| <a name="module_create_root_ca_iam"></a> [create\_root\_ca\_iam](#module\_create\_root\_ca\_iam) | ./modules/terraform-aws-ca-iam | n/a |
| <a name="module_create_rsa_issuing_ca_lambda"></a> [create\_rsa\_issuing\_ca\_lambda](#module\_create\_rsa\_issuing\_ca\_lambda) | ./modules/terraform-aws-ca-lambda | n/a |
| <a name="module_create_rsa_root_ca_lambda"></a> [create\_rsa\_root\_ca\_lambda](#module\_create\_rsa\_root\_ca\_lambda) | ./modules/terraform-aws-ca-lambda | n/a |
| <a name="module_db-reader-role"></a> [db-reader-role](#module\_db-reader-role) | ./modules/terraform-aws-ca-iam | n/a |
| <a name="module_dynamodb"></a> [dynamodb](#module\_dynamodb) | ./modules/terraform-aws-ca-dynamodb | n/a |
| <a name="module_expiry_iam"></a> [expiry\_iam](#module\_expiry\_iam) | ./modules/terraform-aws-ca-iam | n/a |
| <a name="module_expiry_lambda"></a> [expiry\_lambda](#module\_expiry\_lambda) | ./modules/terraform-aws-ca-lambda | n/a |
| <a name="module_external_s3"></a> [external\_s3](#module\_external\_s3) | ./modules/terraform-aws-ca-s3 | n/a |
| <a name="module_internal_s3"></a> [internal\_s3](#module\_internal\_s3) | ./modules/terraform-aws-ca-s3 | n/a |
| <a name="module_issuing_crl_iam"></a> [issuing\_crl\_iam](#module\_issuing\_crl\_iam) | ./modules/terraform-aws-ca-iam | n/a |
| <a name="module_kms_rsa_issuing_ca"></a> [kms\_rsa\_issuing\_ca](#module\_kms\_rsa\_issuing\_ca) | ./modules/terraform-aws-ca-kms | n/a |
| <a name="module_kms_rsa_root_ca"></a> [kms\_rsa\_root\_ca](#module\_kms\_rsa\_root\_ca) | ./modules/terraform-aws-ca-kms | n/a |
| <a name="module_kms_tls_keygen"></a> [kms\_tls\_keygen](#module\_kms\_tls\_keygen) | ./modules/terraform-aws-ca-kms | n/a |
| <a name="module_notify_lambda"></a> [notify\_lambda](#module\_notify\_lambda) | ./modules/terraform-aws-ca-lambda | n/a |
| <a name="module_notify_slack_iam"></a> [notify\_slack\_iam](#module\_notify\_slack\_iam) | ./modules/terraform-aws-ca-iam | n/a |
| <a name="module_root_crl_iam"></a> [root\_crl\_iam](#module\_root\_crl\_iam) | ./modules/terraform-aws-ca-iam | n/a |
| <a name="module_rsa_issuing_ca_crl_lambda"></a> [rsa\_issuing\_ca\_crl\_lambda](#module\_rsa\_issuing\_ca\_crl\_lambda) | ./modules/terraform-aws-ca-lambda | n/a |
| <a name="module_rsa_root_ca_crl_lambda"></a> [rsa\_root\_ca\_crl\_lambda](#module\_rsa\_root\_ca\_crl\_lambda) | ./modules/terraform-aws-ca-lambda | n/a |
| <a name="module_rsa_tls_cert_lambda"></a> [rsa\_tls\_cert\_lambda](#module\_rsa\_tls\_cert\_lambda) | ./modules/terraform-aws-ca-lambda | n/a |
| <a name="module_scheduler"></a> [scheduler](#module\_scheduler) | ./modules/terraform-aws-ca-scheduler | n/a |
| <a name="module_scheduler-role"></a> [scheduler-role](#module\_scheduler-role) | ./modules/terraform-aws-ca-iam | n/a |
| <a name="module_slack_secret"></a> [slack\_secret](#module\_slack\_secret) | ./modules/terraform-aws-ca-secret | n/a |
| <a name="module_sns_ca_notifications"></a> [sns\_ca\_notifications](#module\_sns\_ca\_notifications) | ./modules/terraform-aws-ca-sns | n/a |
| <a name="module_step-function"></a> [step-function](#module\_step-function) | ./modules/terraform-aws-ca-step-function | n/a |
| <a name="module_step-function-role"></a> [step-function-role](#module\_step-function-role) | ./modules/terraform-aws-ca-iam | n/a |
| <a name="module_tls_keygen_iam"></a> [tls\_keygen\_iam](#module\_tls\_keygen\_iam) | ./modules/terraform-aws-ca-iam | n/a |

## Resources

| Name | Type |
|------|------|
| [aws_s3_object.cert_info](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_object) | resource |
| [aws_s3_object.csrs](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_object) | resource |
| [aws_s3_bucket.external](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/s3_bucket) | data source |
| [aws_secretsmanager_secret.shared_slack](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/secretsmanager_secret) | data source |

## Inputs

| Name | Description | Type | Default | Required |
|------|-------------|------|---------|:--------:|
| <a name="input_access_logs"></a> [access\_logs](#input\_access\_logs) | Enable access logs for S3 buckets, requires log\_bucket variable to be set | `bool` | `false` | no |
| <a name="input_additional_dynamodb_tags"></a> [additional\_dynamodb\_tags](#input\_additional\_dynamodb\_tags) | Tags added to DynamoDB tables, merged with default tags | `map(string)` | `{}` | no |
| <a name="input_additional_lambda_tags"></a> [additional\_lambda\_tags](#input\_additional\_lambda\_tags) | Tags added to Lambda functions, merged with default tags | `map(string)` | `{}` | no |
| <a name="input_additional_s3_tags"></a> [additional\_s3\_tags](#input\_additional\_s3\_tags) | Tags added to S3 buckets, merged with default tags | `map(string)` | `{}` | no |
| <a name="input_aws_principals"></a> [aws\_principals](#input\_aws\_principals) | List of ARNs for AWS principals allowed to assume DynamoDB reader role or execute the tls\_cert lambda | `list(string)` | `[]` | no |
| <a name="input_blocked_encryption_types"></a> [blocked\_encryption\_types](#input\_blocked\_encryption\_types) | Server side encryption types to block on S3 buckets, currently AWS supports SSE-C only. Set to [] to allow all encryption types | `list(string)` | <pre>[<br/>  "SSE-C"<br/>]</pre> | no |
| <a name="input_bucket_key_enabled"></a> [bucket\_key\_enabled](#input\_bucket\_key\_enabled) | Whether or not to use Amazon S3 Bucket Keys for SSE-KMS | `bool` | `false` | no |
| <a name="input_bucket_prefix"></a> [bucket\_prefix](#input\_bucket\_prefix) | First part of s3 bucket name to ensure uniqueness, if left blank a random suffix will be used instead | `string` | `""` | no |
| <a name="input_cdp_protocols"></a> [cdp\_protocols](#input\_cdp\_protocols) | Protocols for CRL Distribution Point (CDP) URLs in issued certificates, any combination of HTTP and HTTPS. Empty list for no CDP. Ignored unless public\_crl is true | `list(string)` | <pre>[<br/>  "HTTP",<br/>  "HTTPS"<br/>]</pre> | no |
| <a name="input_cert_info_files"></a> [cert\_info\_files](#input\_cert\_info\_files) | List of file names to be uploaded to internal S3 bucket for processing | `list(string)` | `[]` | no |
| <a name="input_cert_info_path"></a> [cert\_info\_path](#input\_cert\_info\_path) | Path to directory containing the certificate info JSON files and csrs subdirectory. Defaults to the environment subdirectory of certs within the Terraform working directory, e.g. certs/dev. Set to a separate directory for each CA when more than one CA is deployed from the same Terraform configuration | `string` | `""` | no |
| <a name="input_cloudfront_geo_restricted_locations"></a> [cloudfront\_geo\_restricted\_locations](#input\_cloudfront\_geo\_restricted\_locations) | List of countries to block from CloudFront Distribution | `list(string)` | <pre>[<br/>  "CN",<br/>  "IR",<br/>  "KP",<br/>  "RU"<br/>]</pre> | no |
| <a name="input_cloudfront_minimum_protocol_version"></a> [cloudfront\_minimum\_protocol\_version](#input\_cloudfront\_minimum\_protocol\_version) | CloudFront minimum TLS protocol version | `string` | `"TLSv1.2_2021"` | no |
| <a name="input_cloudfront_web_acl_id"></a> [cloudfront\_web\_acl\_id](#input\_cloudfront\_web\_acl\_id) | WAF attachment for the public CRL CloudFront distribution, expects the WAF ARN | `string` | `null` | no |
| <a name="input_csr_files"></a> [csr\_files](#input\_csr\_files) | List of CSR file names to be uploaded to internal S3 bucket for processing | `list(string)` | `[]` | no |
| <a name="input_custom_extension_allowlist"></a> [custom\_extension\_allowlist](#input\_custom\_extension\_allowlist) | List of X.509 extension OIDs callers may include via the 'extensions' field when requesting a TLS certificate. Empty by default, which disables the feature. Extensions the CA emits itself (basicConstraints, keyUsage, subjectAltName, extendedKeyUsage, etc.) are always rejected regardless of this list. | `list(string)` | `[]` | no |
| <a name="input_custom_sns_topic_display_name"></a> [custom\_sns\_topic\_display\_name](#input\_custom\_sns\_topic\_display\_name) | Customised SNS topic display name, leave empty to use standard naming convention | `string` | `""` | no |
| <a name="input_custom_sns_topic_name"></a> [custom\_sns\_topic\_name](#input\_custom\_sns\_topic\_name) | Customised SNS topic name, leave empty to use standard naming convention | `string` | `""` | no |
| <a name="input_default_aws_kms_key_for_s3"></a> [default\_aws\_kms\_key\_for\_s3](#input\_default\_aws\_kms\_key\_for\_s3) | Use default AWS KMS key instead of customer managed key for S3 bucket encryption. Applicable only if "sse\_algorithm" is "aws:kms" | `bool` | `false` | no |
| <a name="input_dynamodb_deletion_protection"></a> [dynamodb\_deletion\_protection](#input\_dynamodb\_deletion\_protection) | Enable deletion protection for the DynamoDB table | `bool` | `false` | no |
| <a name="input_env"></a> [env](#input\_env) | Environment name, e.g. dev | `string` | `"dev"` | no |
| <a name="input_existing_slack_secret_name"></a> [existing\_slack\_secret\_name](#input\_existing\_slack\_secret\_name) | Name of an existing AWS Secrets Manager secret containing the Slack OAuth token, owned by another CA deployment in the same AWS account and region. Secrets Manager secrets are regional and are looked up in the provider region, so a deployment in another region needs its own secret, or a replica of this one. When set, this deployment uses the existing secret and doesn't create its own, so the token only needs to be uploaded once per region | `string` | `""` | no |
| <a name="input_expiry_reminders"></a> [expiry\_reminders](#input\_expiry\_reminders) | List of days before certificate expiry to send reminder notifications, set to empty list to disable expiry reminders | `list(number)` | <pre>[<br/>  30,<br/>  15,<br/>  7,<br/>  1<br/>]</pre> | no |
| <a name="input_external_s3_bucket_name"></a> [external\_s3\_bucket\_name](#input\_external\_s3\_bucket\_name) | Name of an existing external S3 bucket for CRL and CA certificate publication, owned by another CA deployment in the same AWS account. When set, this deployment publishes its (project-prefixed) CRL and certificate files to the shared bucket and does not create its own external S3 bucket, CloudFront distribution, TLS certificate or DNS record | `string` | `""` | no |
| <a name="input_filter_pattern"></a> [filter\_pattern](#input\_filter\_pattern) | Filter pattern for CloudWatch logs subscription filter | `string` | `""` | no |
| <a name="input_hosted_zone_domain"></a> [hosted\_zone\_domain](#input\_hosted\_zone\_domain) | Hosted zone domain, e.g. dev.ca.example.com | `string` | `""` | no |
| <a name="input_hosted_zone_id"></a> [hosted\_zone\_id](#input\_hosted\_zone\_id) | Hosted zone ID for public zone, e.g. Z0123456XXXXXXXXXXX | `string` | `""` | no |
| <a name="input_issuing_ca_info"></a> [issuing\_ca\_info](#input\_issuing\_ca\_info) | Issuing CA certificate information | <pre>object({<br/>    commonName           = string<br/>    country              = optional(string)<br/>    state                = optional(string)<br/>    lifetime             = optional(number)<br/>    locality             = optional(string)<br/>    organization         = optional(string)<br/>    organizationalUnit   = optional(string)<br/>    emailAddress         = optional(string)<br/>    pathLengthConstraint = optional(number)<br/>  })</pre> | <pre>{<br/>  "commonName": "Serverless Issuing CA",<br/>  "country": "GB",<br/>  "emailAddress": null,<br/>  "lifetime": 3650,<br/>  "locality": "London",<br/>  "organization": "Serverless",<br/>  "organizationalUnit": "IT",<br/>  "pathLengthConstraint": null,<br/>  "state": "London"<br/>}</pre> | no |
| <a name="input_issuing_ca_key_spec"></a> [issuing\_ca\_key\_spec](#input\_issuing\_ca\_key\_spec) | Issuing CA key specification | `string` | `"ECC_NIST_P384"` | no |
| <a name="input_issuing_crl_days"></a> [issuing\_crl\_days](#input\_issuing\_crl\_days) | Number of days before Issuing CA CRL expires, in addition to seconds. Must be greater than or equal to Step Function interval | `number` | `1` | no |
| <a name="input_issuing_crl_seconds"></a> [issuing\_crl\_seconds](#input\_issuing\_crl\_seconds) | Number of seconds before Issuing CA CRL expires, in addition to days. Used for overlap in case of clock skew | `number` | `600` | no |
| <a name="input_kms_arn_resource"></a> [kms\_arn\_resource](#input\_kms\_arn\_resource) | KMS key ARN used for general resource encryption, different from key used for CA key protection | `string` | `""` | no |
| <a name="input_kms_key_alias"></a> [kms\_key\_alias](#input\_kms\_key\_alias) | KMS key alias for bucket encryption with key rotation disabled, if left at default, TLS key gen KMS key will be used | `string` | `""` | no |
| <a name="input_log_bucket"></a> [log\_bucket](#input\_log\_bucket) | Name of log bucket, if access\_logs variable set to true | `string` | `""` | no |
| <a name="input_logging_account_id"></a> [logging\_account\_id](#input\_logging\_account\_id) | AWS Account ID of central logging account for CloudWatch subscription filters | `string` | `""` | no |
| <a name="input_max_cert_lifetime"></a> [max\_cert\_lifetime](#input\_max\_cert\_lifetime) | Maximum end entity certificate lifetime in days | `number` | `365` | no |
| <a name="input_memory_size"></a> [memory\_size](#input\_memory\_size) | Standard memory allocation for Lambda functions | `number` | `128` | no |
| <a name="input_prod_envs"></a> [prod\_envs](#input\_prod\_envs) | List of production environment names, for these names the environment name suffix is not required in resource names | `list(string)` | <pre>[<br/>  "prd",<br/>  "prod"<br/>]</pre> | no |
| <a name="input_project"></a> [project](#input\_project) | abbreviation for the project, forms first part of resource names | `string` | `"serverless"` | no |
| <a name="input_public_crl"></a> [public\_crl](#input\_public\_crl) | Whether to make the CRL and CA certificates publicly available | `bool` | `false` | no |
| <a name="input_root_ca_info"></a> [root\_ca\_info](#input\_root\_ca\_info) | Root CA certificate information | <pre>object({<br/>    commonName           = string<br/>    country              = optional(string)<br/>    state                = optional(string)<br/>    lifetime             = optional(number)<br/>    locality             = optional(string)<br/>    organization         = optional(string)<br/>    organizationalUnit   = optional(string)<br/>    emailAddress         = optional(string)<br/>    pathLengthConstraint = optional(number)<br/>  })</pre> | <pre>{<br/>  "commonName": "Serverless Root CA",<br/>  "country": "GB",<br/>  "emailAddress": null,<br/>  "lifetime": 7300,<br/>  "locality": "London",<br/>  "organization": "Serverless",<br/>  "organizationalUnit": "IT",<br/>  "pathLengthConstraint": null,<br/>  "state": "London"<br/>}</pre> | no |
| <a name="input_root_ca_key_spec"></a> [root\_ca\_key\_spec](#input\_root\_ca\_key\_spec) | Root CA key specification | `string` | `"ECC_NIST_P384"` | no |
| <a name="input_root_crl_days"></a> [root\_crl\_days](#input\_root\_crl\_days) | Number of days before Root CA CRL expires, in addition to seconds. Must be greater than or equal to Step Function interval | `number` | `1` | no |
| <a name="input_root_crl_seconds"></a> [root\_crl\_seconds](#input\_root\_crl\_seconds) | Number of seconds before Root CA CRL expires, in addition to days. Used for overlap in case of clock skew | `number` | `600` | no |
| <a name="input_runtime"></a> [runtime](#input\_runtime) | Lambda language runtime. Defaults to the `python-version` in repo and can be overridden. | `string` | `""` | no |
| <a name="input_s3_aws_principals"></a> [s3\_aws\_principals](#input\_s3\_aws\_principals) | List of AWS Principals to allow access to external S3 bucket | `list(string)` | `[]` | no |
| <a name="input_schedule_expression"></a> [schedule\_expression](#input\_schedule\_expression) | Step function schedule in cron format, must be daily or more frequent for expiry reminders to work correctly, interval should be same as issuing\_crl\_days | `string` | `"cron(15 8 * * ? *)"` | no |
| <a name="input_secret_recovery_window_in_days"></a> [secret\_recovery\_window\_in\_days](#input\_secret\_recovery\_window\_in\_days) | Number of days that AWS Secrets Manager waits before deleting a secret | `number` | `7` | no |
| <a name="input_slack_bad_emoji"></a> [slack\_bad\_emoji](#input\_slack\_bad\_emoji) | Slack emoji for bad events | `string` | `":octagonal_sign:"` | no |
| <a name="input_slack_channels"></a> [slack\_channels](#input\_slack\_channels) | List of Slack Channels | `list(string)` | `[]` | no |
| <a name="input_slack_good_emoji"></a> [slack\_good\_emoji](#input\_slack\_good\_emoji) | Slack emoji for good events | `string` | `":white_check_mark:"` | no |
| <a name="input_slack_token"></a> [slack\_token](#input\_slack\_token) | Slack App OAuth token | `string` | `""` | no |
| <a name="input_slack_username"></a> [slack\_username](#input\_slack\_username) | Slack username appearing in the from field in the Slack message | `string` | `"Serverless CA"` | no |
| <a name="input_slack_warning_emoji"></a> [slack\_warning\_emoji](#input\_slack\_warning\_emoji) | Slack emoji for warning events | `string` | `":warning:"` | no |
| <a name="input_sns_email_subscriptions"></a> [sns\_email\_subscriptions](#input\_sns\_email\_subscriptions) | List of email addresses to subscribe to SNS topic | `list(string)` | `[]` | no |
| <a name="input_sns_lambda_subscriptions"></a> [sns\_lambda\_subscriptions](#input\_sns\_lambda\_subscriptions) | A map of lambda names to arns to subscribe to SNS topic | `map(string)` | `{}` | no |
| <a name="input_sns_policy"></a> [sns\_policy](#input\_sns\_policy) | A string containing the SNS policy, if used | `string` | `""` | no |
| <a name="input_sns_policy_template"></a> [sns\_policy\_template](#input\_sns\_policy\_template) | Name of SNS policy template file, if used | `string` | `"default"` | no |
| <a name="input_sns_sqs_subscriptions"></a> [sns\_sqs\_subscriptions](#input\_sns\_sqs\_subscriptions) | A map of SQS names to arns to subscribe to the SNS topic | `map(string)` | `{}` | no |
| <a name="input_sse_algorithm"></a> [sse\_algorithm](#input\_sse\_algorithm) | Server side encryption algorithm for internal S3 bucket object upload | `string` | `""` | no |
| <a name="input_subscription_filter_destination"></a> [subscription\_filter\_destination](#input\_subscription\_filter\_destination) | CloudWatch log subscription filter destination, last section of ARN | `string` | `""` | no |
| <a name="input_tags"></a> [tags](#input\_tags) | see also additional\_s3\_tags, additional\_dynamodb\_tags, additional\_lambda\_tags | `map(string)` | `{}` | no |
| <a name="input_timeout"></a> [timeout](#input\_timeout) | Amount of time Lambda Function has to run in seconds | `number` | `180` | no |
| <a name="input_workload_account_id"></a> [workload\_account\_id](#input\_workload\_account\_id) | Workload account ID allowed to subscribe to SNS topic if cross-account policy used | `string` | `""` | no |
| <a name="input_xray_enabled"></a> [xray\_enabled](#input\_xray\_enabled) | Whether to enable active tracing with AWS X-Ray | `bool` | `true` | no |

## Outputs

| Name | Description |
|------|-------------|
| <a name="output_ca_bundle_s3_key"></a> [ca\_bundle\_s3\_key](#output\_ca\_bundle\_s3\_key) | S3 key (name) of CA bundle |
| <a name="output_ca_bundle_s3_location"></a> [ca\_bundle\_s3\_location](#output\_ca\_bundle\_s3\_location) | S3 location of CA bundle for use as a TrustStore |
| <a name="output_cloudfront_domain_name"></a> [cloudfront\_domain\_name](#output\_cloudfront\_domain\_name) | Domain name of CloudFront distribution used for public CRL |
| <a name="output_external_s3_bucket_name"></a> [external\_s3\_bucket\_name](#output\_external\_s3\_bucket\_name) | External S3 bucket name |
| <a name="output_internal_s3_bucket_name"></a> [internal\_s3\_bucket\_name](#output\_internal\_s3\_bucket\_name) | Internal S3 bucket name |
| <a name="output_issuing_ca_cert_s3_location"></a> [issuing\_ca\_cert\_s3\_location](#output\_issuing\_ca\_cert\_s3\_location) | S3 location of Issuing CA certificate file |
| <a name="output_issuing_ca_crl_s3_location"></a> [issuing\_ca\_crl\_s3\_location](#output\_issuing\_ca\_crl\_s3\_location) | S3 location of Issuing CA CRL file |
| <a name="output_root_ca_cert_s3_location"></a> [root\_ca\_cert\_s3\_location](#output\_root\_ca\_cert\_s3\_location) | S3 location of Root CA certificate file |
| <a name="output_root_ca_crl_s3_location"></a> [root\_ca\_crl\_s3\_location](#output\_root\_ca\_crl\_s3\_location) | S3 location of Root CA CRL file |
| <a name="output_slack_secret_name"></a> [slack\_secret\_name](#output\_slack\_secret\_name) | Name of AWS Secrets Manager secret holding the Slack OAuth token, whether created by this deployment or shared with it, for reuse by another CA deployment in the same AWS account and region. Null when Slack isn't configured |
| <a name="output_sns_topic_arn"></a> [sns\_topic\_arn](#output\_sns\_topic\_arn) | SNS topic ARN |
<!-- END_TF_DOCS -->