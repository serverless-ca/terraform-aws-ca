import boto3
import os


def get_kms_details(key_purpose, session=None):
    """
    Get the KMS ARN based on the key purpose
    """
    if session is None:
        kms_client = boto3.client("kms")
    else:
        kms_client = session.client("kms")

    # paginate, as AWS managed aliases (alias/aws/...) can push CA key aliases beyond the first page
    key_aliases = [alias for page in kms_client.get_paginator("list_aliases").paginate() for alias in page["Aliases"]]
    # optional CA_PROJECT filter to target one of several CA deployments in the same account
    project = os.environ.get("CA_PROJECT")
    if project:
        key_aliases = [k for k in key_aliases if k["AliasName"].startswith(f"alias/{project}-")]
    key_aliases = [k for k in key_aliases if key_purpose in k["AliasName"]]

    if not key_aliases:
        project_text = f" for CA project {project}" if project else ""
        raise ValueError(f"No KMS key alias containing {key_purpose} found{project_text}")

    key_alias = key_aliases[0]["AliasName"]

    return key_alias, kms_client.describe_key(KeyId=key_alias)["KeyMetadata"]["Arn"]
