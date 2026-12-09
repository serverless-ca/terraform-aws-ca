resource "aws_kms_key" "encryption" {
  description             = var.description == "" ? local.key_description : var.description
  deletion_window_in_days = 7
  enable_key_rotation     = var.enable_key_rotation
  policy = templatefile("${path.module}/templates/${var.kms_policy}.json.tpl", {
    account_id = data.aws_caller_identity.current.account_id,
    region     = data.aws_region.current.region
  })
  customer_master_key_spec = var.customer_master_key_spec
  key_usage                = var.key_usage

  lifecycle {
    # changing the key spec forces replacement of the KMS key, which for a CA would leave
    # the existing CA certificate without its private key. An existing key therefore keeps
    # its key spec when the variable or its default changes. To change the key spec of a
    # CA, delete the DynamoDB item for the CA and replace the KMS key, see FAQ
    ignore_changes = [customer_master_key_spec]
  }
}

resource "aws_kms_alias" "encryption" {
  name          = contains(var.prod_envs, var.env) ? "alias/${var.project}" : "alias/${var.project}-${var.env}"
  target_key_id = aws_kms_key.encryption.key_id
}
