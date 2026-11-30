import base64
import json
import urllib.request

import boto3
import pytest
import structlog
from assertpy import assert_that
from cryptography import x509
from cryptography.x509.oid import ExtensionOID

from utils.modules.aws.lambdas import get_lambda_name
from utils.modules.certs.crypto import create_csr_info
from .helper import helper_get_certificate, helper_invoke_tls_cert_lambda

structlog.configure(
    processors=[
        structlog.stdlib.filter_by_level,
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
        structlog.processors.JSONRenderer(),
    ],
    context_class=dict,
    logger_factory=structlog.stdlib.LoggerFactory(),
    wrapper_class=structlog.stdlib.BoundLogger,
    cache_logger_on_first_use=True,
)

log = structlog.get_logger(__name__)

# Tests that CRL Distribution Points (CDPs) in certificates issued by the deployed CA match the
# Terraform variables public_crl and cdp_protocols, read back from the TLS Lambda environment.
# The CI workflows delete and recreate the CA on each run, so the Issuing CA certificate
# reflects the current configuration as well as newly issued end entity certificates.

_SCHEMES = {"HTTP": "http", "HTTPS": "https"}
_CRL_FETCH_TIMEOUT_SECONDS = 30


def _tls_lambda_env_vars():
    config = boto3.client("lambda").get_function_configuration(FunctionName=get_lambda_name("-tls"))
    return config["Environment"]["Variables"]


def _ca_name(env_vars, hierarchy):
    """Mirrors utils.certs.ca.ca_name in the Lambda function code"""
    project = env_vars["PROJECT"]
    env_name = env_vars["ENVIRONMENT_NAME"]
    prod_envs = json.loads(env_vars.get("PROD_ENVIRONMENTS") or '["prd", "prod"]')
    if env_name in prod_envs:
        return f"{project}-{hierarchy}-ca"
    return f"{project}-{hierarchy}-ca-{env_name}"


def _expected_cdp_urls(env_vars, hierarchy):
    """Expected CDP URLs, in configured order, or an empty list if no CDP should be published"""
    if env_vars.get("PUBLIC_CRL") != "enabled":
        return []

    # CDP_PROTOCOLS not set by earlier module versions, which published HTTP only
    cdp_protocols = json.loads(env_vars.get("CDP_PROTOCOLS", '["HTTP"]'))
    domain = env_vars["DOMAIN"]
    crl_name = _ca_name(env_vars, hierarchy)

    return [f"{_SCHEMES[protocol]}://{domain}/{crl_name}.crl" for protocol in cdp_protocols]


def _cdp_urls(cert):
    try:
        cdp = cert.extensions.get_extension_for_oid(ExtensionOID.CRL_DISTRIBUTION_POINTS).value
    except x509.ExtensionNotFound:
        return []

    return [
        general_name.value
        for distribution_point in cdp
        for general_name in distribution_point.full_name or []
        if isinstance(general_name, x509.UniformResourceIdentifier)
    ]


def _fetch_issuing_ca_cert():
    response = helper_invoke_tls_cert_lambda({"ca_chain_only": True})
    return x509.load_pem_x509_certificate(base64.b64decode(response["Base64IssuingCaCertificate"]))


def _fetch_root_ca_cert():
    response = helper_invoke_tls_cert_lambda({"ca_chain_only": True})
    return x509.load_pem_x509_certificate(base64.b64decode(response["Base64RootCaCertificate"]))


def _assert_crl_retrievable(url, issuer_cert):
    """Downloads CRL from CDP URL and checks it was issued and signed by the expected CA"""
    assert url.startswith(("http://", "https://"))
    with urllib.request.urlopen(url, timeout=_CRL_FETCH_TIMEOUT_SECONDS) as response:  # nosec B310 - scheme checked
        crl = x509.load_der_x509_crl(response.read())

    assert_that(crl.issuer).is_equal_to(issuer_cert.subject)
    assert_that(crl.is_signature_valid(issuer_cert.public_key())).is_true()


def test_issuing_ca_cert_cdp_matches_configuration():
    """
    Test Issuing CA certificate CDP, pointing to the Root CA CRL, matches public_crl and cdp_protocols
    """
    env_vars = _tls_lambda_env_vars()
    expected = _expected_cdp_urls(env_vars, "root")

    issuing_ca_cert = _fetch_issuing_ca_cert()
    log.info("issuing ca cdp", expected=expected, actual=_cdp_urls(issuing_ca_cert))

    assert_that(_cdp_urls(issuing_ca_cert)).is_equal_to(expected)


def test_end_entity_cert_cdp_matches_configuration():
    """
    Test end entity certificate CDP, pointing to the Issuing CA CRL, matches public_crl and cdp_protocols
    """
    env_vars = _tls_lambda_env_vars()
    expected = _expected_cdp_urls(env_vars, "issuing")

    csr_info = create_csr_info("pipeline-test-cdp.example.com")
    cert_data, _ = helper_get_certificate(csr_info, purposes=["client_auth"], cert_bundle=False)
    cert = x509.load_pem_x509_certificate(cert_data.encode("utf-8"))
    log.info("end entity cdp", expected=expected, actual=_cdp_urls(cert))

    assert_that(_cdp_urls(cert)).is_equal_to(expected)


def test_cdp_urls_serve_crl():
    """
    Test each CDP URL published in certificates, HTTP and / or HTTPS, serves a CRL signed by the issuing CA
    """
    env_vars = _tls_lambda_env_vars()
    root_crl_urls = _expected_cdp_urls(env_vars, "root")
    issuing_crl_urls = _expected_cdp_urls(env_vars, "issuing")
    if not root_crl_urls:
        pytest.skip("No CRL Distribution Points published")

    root_ca_cert = _fetch_root_ca_cert()
    issuing_ca_cert = _fetch_issuing_ca_cert()

    for url in root_crl_urls:
        _assert_crl_retrievable(url, root_ca_cert)

    for url in issuing_crl_urls:
        _assert_crl_retrievable(url, issuing_ca_cert)
