# Terraform module for Certificate Authority on AWS

[![Version](https://img.shields.io/github/v/release/serverless-ca/terraform-aws-ca)](https://github.com/serverless-ca/terraform-aws-ca/releases/tag/v0.1.0)
[![Build](https://img.shields.io/github/actions/workflow/status/serverless-ca/terraform-aws-ca/.github%2Fworkflows%2Fecdsa_default.yml?branch=main)](https://github.com/serverless-ca/terraform-aws-ca/actions/workflows/ecdsa_default.yml)
[![Apache License](https://img.shields.io/badge/License-Apache%20v2-green.svg)](https://github.com/serverless-ca/terraform-aws-ca/blob/main/LICENSE.md)

> [!WARNING]
> **SECURITY ADVISORY**
>
> ECDSA P-256 is [no longer recommended by NSA](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), and has been [deprecated by Google Security](https://blog.google/security/keeping-https-connections-safe-in-chrome/). If you installed the Serverless CA with default settings before version 4.7.0, your Issuing CA will be ECDSA P-256, and you should [replace as soon as possible](https://serverlessca.com/faq/#how-do-i-change-the-algorithm-of-an-existing-ca).
>
> If you're not sure which algorithms your CAs use, check the key spec of both the Root CA and Issuing CA keys in AWS KMS - any CA with an `ECC_NIST_P256` key is affected.
>
> Default CA settings from v4.7.0 onwards [meet NSA guidelines](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) as of December 2026.

**FEATURES**

* Serverless Certificate Authority typically $50 per year
* [Equivalent cost using AWS Private CA around $10,000 per year](https://serverlessca.com/faq/#how-did-you-work-out-the-cost-comparison-with-aws-private-ca)
* CA private keys stored in [FIPS 140-3 level 3 certified hardware](https://aws.amazon.com/about-aws/whats-new/2023/05/aws-kms-hsm-fips-security-level-3)
* Supports [post-quantum cryptography](https://serverlessca.com/pqc/)
* Published as a public [Terraform registry module](https://registry.terraform.io/modules/serverless-ca/ca/aws/latest)
* 100% serverless:

<a href="#"><img src="https://raw.githubusercontent.com/serverless-ca/terraform-aws-ca/main/docs/assets/images/ca-architecture-slack.png" /></a>

* Wide range of [configuration options](https://serverlessca.com/options/) including [Slack notifications](https://serverlessca.com/notifications/):

<a href="#"><img src="https://raw.githubusercontent.com/serverless-ca/terraform-aws-ca/main/docs/assets/images/slack-issued.png" /></a>

> 📄 Detailed documentation is on our [Docs](https://serverlessca.com) site. If testing the Serverless CA for the first time, use the [Getting Started](https://serverlessca.com/getting-started/) guide.

> 📢 We welcome contributions! See the [Contributing Guide](https://github.com/serverless-ca/terraform-aws-ca/blob/main/CONTRIBUTING.md) for how to get started.

## Open Cloud Security Conference - talk and demo
<a href="#"><img src="https://raw.githubusercontent.com/serverless-ca/terraform-aws-ca/main/docs/assets/images/open-cloud-security.png" /></a>
Talk and demo on [YouTube](https://youtu.be/p2Cb5PSXWSE)

## SANS CloudSecNext - talk and demo
<a href="#"><img src="https://raw.githubusercontent.com/serverless-ca/terraform-aws-ca/main/docs/assets/images/sans-cloudsecnext.png" /></a>
Talk and demo on [YouTube](https://youtu.be/JJD2GrZxLq4)

## Blog posts
> 📖 [Open-source cloud Certificate Authority](https://medium.com/@paulschwarzenberger/open-source-cloud-certificate-authority-75609439dfe7)

> 📖 [AWS Application Load Balancer mTLS with open-source cloud CA](https://medium.com/@paulschwarzenberger/aws-application-load-balancer-mtls-with-open-source-cloud-ca-277cb40d60c7)

> 📖 [Amazon CloudFront mTLS with open-source serverless CA](https://medium.com/@paulschwarzenberger/amazon-cloudfront-mtls-with-open-source-serverless-ca-f49ce2bc9874)

> 📖 [AWS IAM Roles Anywhere with open-source private CA](https://medium.com/@paulschwarzenberger/aws-iam-roles-anywhere-with-open-source-private-ca-6c0ec5758b2b)

> 📖 [API Gateway mTLS with open-source cloud CA](https://medium.com/@paulschwarzenberger/api-gateway-mtls-with-open-source-cloud-ca-3362438445de)

> 📖 [Revoking access to IAM Roles Anywhere using open-source private CA](https://medium.com/@paulschwarzenberger/revoking-access-to-iam-roles-anywhere-using-open-source-private-ca-47667cc92299)

> 📖 [Amazon CloudFront origin mTLS with open-source serverless CA](https://medium.com/@paulschwarzenberger/amazon-cloudfront-origin-mtls-with-open-source-serverless-ca-66878107b1d5)

> 📖 [Open-source post-quantum cryptography serverless CA](https://medium.com/@paulschwarzenberger/open-source-post-quantum-cryptography-serverless-ca-a44504da50ea)

> 📖 [IAM Roles Anywhere with post-quantum cryptography](https://medium.com/@paulschwarzenberger/iam-roles-anywhere-with-post-quantum-cryptography-45bd392e8e22)

## Sponsors
This project is supported by [Q-Solution](https://www.q-solution.co.uk)

<a href="#"><img src="https://raw.githubusercontent.com/serverless-ca/terraform-aws-ca/main/docs/assets/images/q-solution.png" /></a>
