# Local tests for the cert_info_path variable, run from the repository root with:
#   terraform init -backend=false && terraform test
# The AWS provider is mocked, so no AWS credentials or deployed CA are needed

mock_provider "aws" {}

variables {
  hosted_zone_domain = "ca.example.com"
}

run "default_path_is_env_directory_in_working_directory" {
  command = plan

  assert {
    condition     = local.cert_info_path == "${path.cwd}/certs/dev"
    error_message = "cert_info_path should default to certs/<env> within the Terraform working directory"
  }
}

run "default_path_follows_env" {
  command = plan

  variables {
    env = "prod"
  }

  assert {
    condition     = local.cert_info_path == "${path.cwd}/certs/prod"
    error_message = "default cert_info_path should use the environment name"
  }
}

run "custom_path_used_for_cert_info_files_and_csrs" {
  command = plan

  variables {
    project         = "pqc"
    cert_info_path  = "tests/fixtures/cert_info_path/pqc/dev"
    cert_info_files = ["tls", "revoked"]
    csr_files       = ["pqc.csr"]
  }

  assert {
    condition     = aws_s3_object.cert_info["tls"].source == "tests/fixtures/cert_info_path/pqc/dev/tls.json"
    error_message = "tls.json should be read from cert_info_path"
  }

  assert {
    condition     = aws_s3_object.cert_info["revoked"].source == "tests/fixtures/cert_info_path/pqc/dev/revoked.json"
    error_message = "revoked.json should be read from cert_info_path"
  }

  assert {
    condition     = aws_s3_object.csrs["pqc.csr"].source == "tests/fixtures/cert_info_path/pqc/dev/csrs/pqc.csr"
    error_message = "CSR files should be read from the csrs subdirectory of cert_info_path"
  }

  assert {
    condition     = aws_s3_object.cert_info["tls"].source_hash == filemd5("tests/fixtures/cert_info_path/pqc/dev/tls.json")
    error_message = "tls.json source hash should be calculated from the file in cert_info_path"
  }

  # S3 object keys must not change, as the Lambda functions and step function read fixed keys
  assert {
    condition     = aws_s3_object.cert_info["tls"].key == "tls.json" && aws_s3_object.csrs["pqc.csr"].key == "csrs/pqc.csr"
    error_message = "S3 object keys should not depend on cert_info_path"
  }
}

run "projects_use_separate_directories" {
  command = plan

  variables {
    project         = "serverless"
    cert_info_path  = "tests/fixtures/cert_info_path/serverless/dev"
    cert_info_files = ["tls", "revoked"]
    csr_files       = ["serverless.csr"]
  }

  assert {
    condition     = aws_s3_object.cert_info["tls"].source_hash == filemd5("tests/fixtures/cert_info_path/serverless/dev/tls.json")
    error_message = "serverless project should read its own tls.json"
  }

  assert {
    condition     = aws_s3_object.cert_info["tls"].source_hash != filemd5("tests/fixtures/cert_info_path/pqc/dev/tls.json")
    error_message = "serverless project should not read the pqc project's tls.json"
  }

  assert {
    condition     = aws_s3_object.csrs["serverless.csr"].source == "tests/fixtures/cert_info_path/serverless/dev/csrs/serverless.csr"
    error_message = "serverless project should read CSRs from its own csrs subdirectory"
  }
}

run "trailing_slash_is_ignored" {
  command = plan

  variables {
    cert_info_path  = "tests/fixtures/cert_info_path/pqc/dev/"
    cert_info_files = ["tls"]
  }

  assert {
    condition     = aws_s3_object.cert_info["tls"].source == "tests/fixtures/cert_info_path/pqc/dev/tls.json"
    error_message = "a trailing slash on cert_info_path should not produce a double slash in the file path"
  }
}
