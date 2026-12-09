from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtensionOID, NameOID

import utils.certs.ca as ca_module
from utils.certs.ca import (
    DEFAULT_CDP_PROTOCOLS,
    ca_cdp_protocols,
    ca_crl_distribution_points,
    ca_kms_sign_ca_certificate_request,
    ca_kms_sign_tls_certificate_request,
)

# Tests for the CRL Distribution Point (CDP) protocols configured by the Terraform variable
# cdp_protocols, passed to Lambda functions as the CDP_PROTOCOLS environment variable

PROJECT = "serverless"
ENV_NAME = "dev"
DOMAIN = "ca.example.com"
ROOT_CRL_HTTP = f"http://{DOMAIN}/serverless-root-ca-dev.crl"
ROOT_CRL_HTTPS = f"https://{DOMAIN}/serverless-root-ca-dev.crl"
ISSUING_CRL_HTTP = f"http://{DOMAIN}/serverless-issuing-ca-dev.crl"
ISSUING_CRL_HTTPS = f"https://{DOMAIN}/serverless-issuing-ca-dev.crl"

# (cdp_protocols, expected root CA CRL URLs, expected issuing CA CRL URLs)
CDP_SETTINGS = [
    pytest.param(["HTTP", "HTTPS"], [ROOT_CRL_HTTP, ROOT_CRL_HTTPS], [ISSUING_CRL_HTTP, ISSUING_CRL_HTTPS], id="both"),
    pytest.param(["HTTP"], [ROOT_CRL_HTTP], [ISSUING_CRL_HTTP], id="http"),
    pytest.param(["HTTPS"], [ROOT_CRL_HTTPS], [ISSUING_CRL_HTTPS], id="https"),
    pytest.param([], [], [], id="none"),
]


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in ("PUBLIC_CRL", "CDP_PROTOCOLS", "PROD_ENVIRONMENTS"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def signing_key(monkeypatch):
    """Replace the KMS-backed private key class with a local key, so certificates can be signed offline"""
    key = ec.generate_private_key(ec.SECP384R1())
    monkeypatch.setattr(ca_module, "crypto_select_class", lambda kms_key_spec: lambda kms_key_id, hash_alg: key)
    return key


def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _ca_cert(key, common_name):
    return (
        x509.CertificateBuilder()
        .subject_name(_name(common_name))
        .issuer_name(_name(common_name))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=365))
        .sign(key, hashes.SHA384())
    )


def _csr(common_name):
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(_name(common_name))
        .sign(ec.generate_private_key(ec.SECP384R1()), hashes.SHA384())
    )


def _cdp_urls(cert):
    """Returns CDP URLs from certificate, or None if the extension isn't present"""
    try:
        cdp = cert.extensions.get_extension_for_oid(ExtensionOID.CRL_DISTRIBUTION_POINTS)
    except x509.ExtensionNotFound:
        return None

    assert cdp.critical is False
    # all URLs are alternative locations for the same CRL, so share a single distribution point
    assert len(cdp.value) == 1
    return [general_name.value for general_name in cdp.value[0].full_name]


def _aia_urls(cert):
    try:
        aia = cert.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS)
    except x509.ExtensionNotFound:
        return None

    return [
        access.access_location.value
        for access in aia.value
        if access.access_method == AuthorityInformationAccessOID.CA_ISSUERS
    ]


def _sign_issuing_ca(enable_public_crl, cdp_protocols, signing_key):
    pem = ca_kms_sign_ca_certificate_request(
        PROJECT,
        ENV_NAME,
        DOMAIN,
        _csr("Test Issuing CA"),
        _ca_cert(signing_key, "Test Root CA"),
        "kms-key-id",
        enable_public_crl,
        {"commonName": "Test Issuing CA", "pathLengthConstraint": 0},
        "ECC_NIST_P384",
        cdp_protocols,
    )
    return x509.load_pem_x509_certificate(pem)


def _sign_leaf(enable_public_crl, cdp_protocols, signing_key):
    csr = _csr("leaf.example.com")
    cert_request_info = {
        "CsrCert": csr,
        "x509Sans": [x509.DNSName("leaf.example.com")],
        "Lifetime": 30,
        "Purposes": ["server_auth"],
        "Extensions": [],
    }
    pem = ca_kms_sign_tls_certificate_request(
        PROJECT,
        ENV_NAME,
        DOMAIN,
        365,
        cert_request_info,
        _ca_cert(signing_key, "Test Issuing CA"),
        "kms-key-id",
        enable_public_crl,
        "ECC_NIST_P384",
        cdp_protocols,
    )
    return x509.load_pem_x509_certificate(pem)


# ca_cdp_protocols - reading Lambda environment variables


def test_cdp_protocols_empty_if_public_crl_not_set(monkeypatch):
    monkeypatch.setenv("CDP_PROTOCOLS", '["HTTP", "HTTPS"]')

    assert not ca_cdp_protocols()


def test_cdp_protocols_ignored_if_public_crl_disabled(monkeypatch):
    monkeypatch.setenv("PUBLIC_CRL", "disabled")
    monkeypatch.setenv("CDP_PROTOCOLS", '["HTTP", "HTTPS"]')

    assert not ca_cdp_protocols()


def test_cdp_protocols_default_if_not_set(monkeypatch):
    monkeypatch.setenv("PUBLIC_CRL", "enabled")

    assert ca_cdp_protocols() == list(DEFAULT_CDP_PROTOCOLS) == ["HTTP", "HTTPS"]


@pytest.mark.parametrize(
    "env_value, expected",
    [
        ('["HTTP", "HTTPS"]', ["HTTP", "HTTPS"]),
        ('["HTTP"]', ["HTTP"]),
        ('["HTTPS"]', ["HTTPS"]),
        ("[]", []),
    ],
)
def test_cdp_protocols_from_environment(monkeypatch, env_value, expected):
    monkeypatch.setenv("PUBLIC_CRL", "enabled")
    monkeypatch.setenv("CDP_PROTOCOLS", env_value)

    assert ca_cdp_protocols() == expected


# ca_crl_distribution_points - building the extension


@pytest.mark.parametrize("cdp_protocols, expected_root, _expected_issuing", CDP_SETTINGS)
def test_crl_distribution_points(cdp_protocols, expected_root, _expected_issuing):
    cdp = ca_crl_distribution_points(DOMAIN, "serverless-root-ca-dev", cdp_protocols)

    if not expected_root:
        assert cdp is None
        return

    assert len(cdp) == 1
    assert [general_name.value for general_name in cdp[0].full_name] == expected_root


def test_crl_distribution_points_follow_configured_order():
    cdp = ca_crl_distribution_points(DOMAIN, "serverless-root-ca-dev", ["HTTPS", "HTTP"])

    assert [general_name.value for general_name in cdp[0].full_name] == [ROOT_CRL_HTTPS, ROOT_CRL_HTTP]


def test_crl_distribution_points_case_insensitive_and_deduplicated():
    cdp = ca_crl_distribution_points(DOMAIN, "serverless-root-ca-dev", ["https", "HTTPS"])

    assert [general_name.value for general_name in cdp[0].full_name] == [ROOT_CRL_HTTPS]


@pytest.mark.parametrize("protocol", ["FTP", "LDAP", ""])
def test_crl_distribution_points_reject_unsupported_protocol(protocol):
    with pytest.raises(ValueError, match="Unsupported CRL Distribution Point protocol"):
        ca_crl_distribution_points(DOMAIN, "serverless-root-ca-dev", ["HTTP", protocol])


# certificates issued by Root CA (Issuing CA certificate) and Issuing CA (end entity certificate)


@pytest.mark.parametrize("cdp_protocols, expected_root, _expected_issuing", CDP_SETTINGS)
def test_issuing_ca_cert_cdp(signing_key, cdp_protocols, expected_root, _expected_issuing):
    cert = _sign_issuing_ca(True, cdp_protocols, signing_key)

    assert _cdp_urls(cert) == (expected_root or None)
    # AIA is published with a public CRL regardless of CDP protocols
    assert _aia_urls(cert) == [f"http://{DOMAIN}/serverless-root-ca-dev.crt"]


@pytest.mark.parametrize("cdp_protocols, _expected_root, expected_issuing", CDP_SETTINGS)
def test_leaf_cert_cdp(signing_key, cdp_protocols, _expected_root, expected_issuing):
    cert = _sign_leaf(True, cdp_protocols, signing_key)

    assert _cdp_urls(cert) == (expected_issuing or None)
    assert _aia_urls(cert) == [f"http://{DOMAIN}/serverless-issuing-ca-dev.crt"]


@pytest.mark.parametrize("cdp_protocols", [["HTTP", "HTTPS"], ["HTTP"], ["HTTPS"]])
def test_issuing_ca_cert_no_cdp_if_public_crl_disabled(signing_key, cdp_protocols):
    cert = _sign_issuing_ca(False, cdp_protocols, signing_key)

    assert _cdp_urls(cert) is None
    assert _aia_urls(cert) is None


@pytest.mark.parametrize("cdp_protocols", [["HTTP", "HTTPS"], ["HTTP"], ["HTTPS"]])
def test_leaf_cert_no_cdp_if_public_crl_disabled(signing_key, cdp_protocols):
    cert = _sign_leaf(False, cdp_protocols, signing_key)

    assert _cdp_urls(cert) is None
    assert _aia_urls(cert) is None


def test_cdp_defaults_to_http_and_https(signing_key):
    """Callers not passing cdp_protocols get the same default as the Terraform variable"""
    csr = _csr("Test Issuing CA")
    pem = ca_kms_sign_ca_certificate_request(
        PROJECT,
        ENV_NAME,
        DOMAIN,
        csr,
        _ca_cert(signing_key, "Test Root CA"),
        "kms-key-id",
        True,
        {"commonName": "Test Issuing CA"},
        "ECC_NIST_P384",
    )

    assert _cdp_urls(x509.load_pem_x509_certificate(pem)) == [ROOT_CRL_HTTP, ROOT_CRL_HTTPS]


def test_cdp_uses_production_ca_name(signing_key, monkeypatch):
    monkeypatch.setenv("PROD_ENVIRONMENTS", '["prod"]')
    csr = _csr("leaf.example.com")
    cert_request_info = {
        "CsrCert": csr,
        "x509Sans": [],
        "Lifetime": 30,
        "Purposes": ["client_auth"],
        "Extensions": [],
    }
    pem = ca_kms_sign_tls_certificate_request(
        PROJECT,
        "prod",
        DOMAIN,
        365,
        cert_request_info,
        _ca_cert(signing_key, "Test Issuing CA"),
        "kms-key-id",
        True,
        "ECC_NIST_P384",
        ["HTTPS"],
    )

    assert _cdp_urls(x509.load_pem_x509_certificate(pem)) == [f"https://{DOMAIN}/serverless-issuing-ca.crl"]
