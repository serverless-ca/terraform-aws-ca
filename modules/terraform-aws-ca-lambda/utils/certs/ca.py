from os import environ
from json import loads
from datetime import datetime, timezone, timedelta
from cryptography import x509
from cryptography.x509 import (
    AccessDescription,
    UniformResourceIdentifier,
    PolicyInformation,
    ObjectIdentifier,
)
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import serialization
from .crypto import (
    crypto_select_class,
    crypto_hash_algorithm,
    crypto_hash_class,
    is_ml_dsa_public_key,
)
from .types import Subject

# CRL Distribution Point (CDP) protocols supported, mapped to URL scheme
CDP_PROTOCOL_SCHEMES = {"HTTP": "http", "HTTPS": "https"}

# default CDP protocols, consistent with Terraform variable cdp_protocols
DEFAULT_CDP_PROTOCOLS = ("HTTP", "HTTPS")


def ca_name(project, env_name, hierarchy):
    prod_envs_str = environ.get("PROD_ENVIRONMENTS")
    if prod_envs_str:
        prod_envs = loads(prod_envs_str)
    else:
        prod_envs = ["prd", "prod"]
    if env_name in prod_envs:
        return f"{project}-{hierarchy.lower()}-ca"

    return f"{project}-{hierarchy.lower()}-ca-{env_name}"


def ca_construct_subject_name(ca_info, ca_hierarchy_type="root"):
    """Constructs subject name for CA certificate"""
    default_common_name = f"Serverless {ca_hierarchy_type.title()} CA"

    subject = subject_from_ca_info(ca_info, default_common_name=default_common_name)

    return subject.x509_name()


def ca_cdp_protocols():
    """Returns CRL Distribution Point protocols from the CDP_PROTOCOLS environment variable,
    a JSON list such as ["HTTP", "HTTPS"], defaulting to DEFAULT_CDP_PROTOCOLS if not set.
    Returns an empty list, i.e. no CDP, unless public CRL is enabled"""
    if environ.get("PUBLIC_CRL") != "enabled":
        return []

    cdp_protocols_str = environ.get("CDP_PROTOCOLS")
    if cdp_protocols_str is None:
        return list(DEFAULT_CDP_PROTOCOLS)

    return loads(cdp_protocols_str)


def ca_crl_distribution_points(domain, crl_name, cdp_protocols):
    """Returns CRL Distribution Points extension with a URL for each protocol in cdp_protocols,
    or None if cdp_protocols is empty. URLs are included in a single distribution point as,
    per RFC 5280, each is an alternative mechanism to obtain the same CRL"""
    urls = []
    for protocol in cdp_protocols:
        scheme = CDP_PROTOCOL_SCHEMES.get(protocol.upper())
        if scheme is None:
            raise ValueError(
                f"Unsupported CRL Distribution Point protocol {protocol}, must be one of "
                f"{', '.join(CDP_PROTOCOL_SCHEMES)}"
            )
        url = f"{scheme}://{domain}/{crl_name}.crl"
        if url not in urls:
            urls.append(url)

    if not urls:
        return None

    return x509.CRLDistributionPoints(
        [
            x509.DistributionPoint(
                [UniformResourceIdentifier(url) for url in urls],
                relative_name=None,
                reasons=None,
                crl_issuer=None,
            )
        ]
    )


def tls_cert_construct_subject_name(csr_cert, cert_request_info):
    """Constructs subject name for end entity certificate"""
    # subject values from CSR
    orig_subject = Subject.from_x509_subject(csr_cert.subject)

    # overwrite subject values from CSR with cert_request_info values if present
    common_name = cert_request_info.get("CommonName") or orig_subject.common_name

    subject = Subject(common_name)
    subject.country = cert_request_info.get("Country") or orig_subject.country
    subject.email_address = cert_request_info.get("EmailAddress") or orig_subject.email_address
    subject.state = cert_request_info.get("State") or orig_subject.state
    subject.locality = cert_request_info.get("Locality") or orig_subject.locality
    subject.organization = cert_request_info.get("Organization") or orig_subject.organization
    subject.organizational_unit = cert_request_info.get("OrganizationalUnit") or orig_subject.organizational_unit

    return subject.x509_name()


# pylint:disable=too-many-arguments,too-many-positional-arguments,too-many-locals
def ca_kms_sign_ca_certificate_request(
    project,
    env_name,
    domain,
    csr_cert,
    ca_cert,
    kms_key_id,
    enable_public_crl,
    issuing_ca_info,
    kms_key_spec="RSA_2048",
    cdp_protocols=DEFAULT_CDP_PROTOCOLS,
):
    """Sign CA certificate signing request using private key in AWS KMS"""

    # get Issuing CA info
    path_length_constraint = issuing_ca_info.get("pathLengthConstraint")
    lifetime = issuing_ca_info.get("lifetime") or 3650
    subject = ca_construct_subject_name(issuing_ca_info, "issuing")

    aia = x509.AuthorityInformationAccess(
        [
            AccessDescription(
                AuthorityInformationAccessOID.CA_ISSUERS,
                UniformResourceIdentifier(f"http://{domain}/{ca_name(project, env_name, 'root')}.crt"),
            )
        ]
    )

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(csr_cert.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=lifetime))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr_cert.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.BasicConstraints(
                ca=True,
                path_length=path_length_constraint,
            ),
            critical=True,
        )
    )

    if enable_public_crl:
        cdp = ca_crl_distribution_points(domain, ca_name(project, env_name, "root"), cdp_protocols)
        if cdp is not None:
            cert = cert.add_extension(cdp, critical=False)
        cert = cert.add_extension(aia, critical=False)

    cert = cert.sign(
        crypto_select_class(kms_key_spec)(kms_key_id, crypto_hash_algorithm(kms_key_spec)),
        crypto_hash_class(kms_key_spec),
    )

    print(f"certificate serial number {cert.serial_number} issued for {cert.subject}")

    return cert.public_bytes(serialization.Encoding.PEM)


# Mapping of extended key usage names to OIDs
EXTENDED_KEY_USAGE_OID_MAP = {
    "TLS_WEB_SERVER_AUTHENTICATION": ExtendedKeyUsageOID.SERVER_AUTH,
    "TLS_WEB_CLIENT_AUTHENTICATION": ExtendedKeyUsageOID.CLIENT_AUTH,
    "CODE_SIGNING": ExtendedKeyUsageOID.CODE_SIGNING,
    "EMAIL_PROTECTION": ExtendedKeyUsageOID.EMAIL_PROTECTION,
    "TIME_STAMPING": ExtendedKeyUsageOID.TIME_STAMPING,
    "OCSP_SIGNING": ExtendedKeyUsageOID.OCSP_SIGNING,
    "IPSEC_END_SYSTEM": ObjectIdentifier("1.3.6.1.5.5.7.3.5"),
    "IPSEC_TUNNEL": ObjectIdentifier("1.3.6.1.5.5.7.3.6"),
    "IPSEC_USER": ObjectIdentifier("1.3.6.1.5.5.7.3.7"),
    "ANY": ObjectIdentifier("2.5.29.37.0"),
}


def ca_build_cert(csr_cert, ca_cert, lifetime, delta, cert_request_info):
    purposes = cert_request_info["Purposes"]
    extended_key_usages = cert_request_info.get("ExtendedKeyUsages", [])

    x509_subject = tls_cert_construct_subject_name(csr_cert, cert_request_info)

    extended_key_usage_oids = []

    # Add OIDs from purposes (legacy support)
    for purpose in purposes:
        if purpose == "server_auth":
            extended_key_usage_oids.append(ExtendedKeyUsageOID.SERVER_AUTH)
        if purpose == "client_auth":
            extended_key_usage_oids.append(ExtendedKeyUsageOID.CLIENT_AUTH)

    # Add OIDs from extended_key_usages
    for eku in extended_key_usages:
        if eku == "NONE":
            # Skip NONE - means no additional extended key usages
            continue
        if eku in EXTENDED_KEY_USAGE_OID_MAP:
            oid = EXTENDED_KEY_USAGE_OID_MAP[eku]
            if oid not in extended_key_usage_oids:
                extended_key_usage_oids.append(oid)
        elif eku.startswith("1.") or eku.startswith("2."):
            # Custom OID
            oid = ObjectIdentifier(eku)
            if oid not in extended_key_usage_oids:
                extended_key_usage_oids.append(oid)

    cert_builder = (
        x509.CertificateBuilder()
        .subject_name(x509_subject)
        .issuer_name(ca_cert.subject)
        .public_key(csr_cert.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before((datetime.now(timezone.utc)) - delta)
        .not_valid_after((datetime.now(timezone.utc)) + timedelta(days=lifetime))
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=False,
                crl_sign=False,
                content_commitment=False,
                # asserted for classical subject keys only: ML-DSA (FIPS 204) is signature-only,
                # and RFC 9881 requires that keyUsage doesn't include keyEncipherment
                key_encipherment=not is_ml_dsa_public_key(csr_cert.public_key()),
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage(extended_key_usage_oids),
            critical=False,
        )
        .add_extension(
            x509.CertificatePolicies([PolicyInformation(ObjectIdentifier("2.23.140.1.2.1"), None)]),
            critical=False,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr_cert.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
    )

    # Append any caller-supplied custom extensions. This is purely additive: the
    # default extension chain above is never replaced, only added to. These have
    # already been authorised against the operator allowlist and the hardcoded
    # denylist in the request layer, and converted to x509 objects in crypto.py.
    for custom_extension, critical in cert_request_info.get("Extensions") or []:
        cert_builder = cert_builder.add_extension(custom_extension, critical=critical)

    return cert_builder


# pylint:disable=too-many-arguments,too-many-positional-arguments,too-many-locals
def ca_kms_sign_tls_certificate_request(
    project,
    env_name,
    domain,
    max_cert_lifetime,
    cert_request_info,
    ca_cert,
    kms_key_id,
    enable_public_crl,
    kms_key_spec="RSA_2048",
    cdp_protocols=DEFAULT_CDP_PROTOCOLS,
):
    csr_cert = cert_request_info["CsrCert"]
    x509_dns_names = cert_request_info["x509Sans"]
    lifetime = cert_request_info["Lifetime"]

    # reduce lifetime to maximum allowed if needed
    lifetime = min(lifetime, max_cert_lifetime)

    delta = timedelta(minutes=5)  # time delta to avoid clock skew issues

    cert = ca_build_cert(csr_cert, ca_cert, lifetime, delta, cert_request_info)

    if len(x509_dns_names) > 0:
        cert = cert.add_extension(
            x509.SubjectAlternativeName(x509_dns_names),
            critical=False,
        )

    if enable_public_crl:

        # construct CRL distribution points, if any CDP protocols configured
        cdp = ca_crl_distribution_points(domain, ca_name(project, env_name, "issuing"), cdp_protocols)
        if cdp is not None:
            cert = cert.add_extension(cdp, critical=False)

        # construct Authority Information Access
        aia = x509.AuthorityInformationAccess(
            [
                AccessDescription(
                    AuthorityInformationAccessOID.CA_ISSUERS,
                    UniformResourceIdentifier(f"http://{domain}/{ca_name(project, env_name, 'issuing')}.crt"),
                )
            ]
        )
        cert = cert.add_extension(aia, critical=False)

    cert = cert.sign(
        crypto_select_class(kms_key_spec)(kms_key_id, crypto_hash_algorithm(kms_key_spec)),
        crypto_hash_class(kms_key_spec),
    )

    print(f"certificate serial number {cert.serial_number} issued for {cert.subject}")

    return cert.public_bytes(serialization.Encoding.PEM)


def ca_bundle_name(project, env_name):
    """Returns CA bundle name for uploading to S3"""
    prod_envs_str = environ.get("PROD_ENVIRONMENTS")
    if prod_envs_str:
        prod_envs = loads(prod_envs_str)
    else:
        prod_envs = ["prd", "prod"]
    if env_name in prod_envs:
        return f"{project}-ca-bundle"
    return f"{project}-ca-bundle-{env_name}"


def ca_create_root_ca(public_key, private_key, root_ca_info, kms_key_spec="RSA_2048"):
    """Creates Root CA self-signed certificate with defined private key"""

    # get Root CA info
    path_length_constraint = root_ca_info.get("pathLengthConstraint")
    lifetime = root_ca_info.get("lifetime") or 7300
    subject = issuer = ca_construct_subject_name(root_ca_info)

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=lifetime))
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.BasicConstraints(
                ca=True,
                path_length=path_length_constraint,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(public_key), critical=False)
        .sign(private_key, crypto_hash_class(kms_key_spec))
    )

    print(f"certificate serial number {cert.serial_number} issued for {cert.subject}")

    return cert.public_bytes(serialization.Encoding.PEM)


def ca_create_kms_root_ca(public_key, kms_key_id, root_ca_info, kms_key_spec="RSA_2048"):
    """Creates Root CA self-signed certificate with private key in KMS"""
    private_key = crypto_select_class(kms_key_spec)(kms_key_id, crypto_hash_algorithm(kms_key_spec))

    return ca_create_root_ca(public_key, private_key, root_ca_info, kms_key_spec)


def ca_get_ca_info(issuing_ca_info, root_ca_info):
    """Returns either Issuing CA info or Root CA info depending on Lambda function environment variable values"""
    if issuing_ca_info.get("commonName"):
        return issuing_ca_info

    return root_ca_info


def subject_from_ca_info(ca_info, default_common_name=None):
    common_name = ca_info.get("commonName")
    if default_common_name:
        common_name = common_name or default_common_name

    subject = Subject(common_name)
    subject.country = ca_info.get("country")
    subject.state = ca_info.get("state")
    subject.locality = ca_info.get("locality")
    subject.organization = ca_info.get("organization")
    subject.organizational_unit = ca_info.get("organizationalUnit")
    subject.email_address = ca_info.get("emailAddress")

    return subject


# pylint:disable=too-many-arguments,too-many-positional-arguments
def ca_kms_publish_crl(
    ca_info,
    ca_key_info,
    time_delta,
    revoked_certs,
    crl_number,
    kms_key_spec="RSA_2048",
):
    """Publishes certificate revocation list signed by private key in KMS"""
    kms_key_id = ca_key_info["KmsKeyId"]
    public_key = ca_key_info["PublicKey"]

    subject = subject_from_ca_info(ca_info, "Serverless Root CA")

    issuer = subject.x509_name()

    builder = x509.CertificateRevocationListBuilder()
    builder = builder.issuer_name(x509.Name(issuer))
    builder = builder.last_update(datetime.today())
    builder = builder.next_update(datetime.today() + time_delta)
    builder = builder.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(public_key), critical=False)
    builder = builder.add_extension(x509.CRLNumber(crl_number), critical=False)

    for revoked_cert in revoked_certs:
        builder = builder.add_revoked_certificate(revoked_cert)

    return builder.sign(
        crypto_select_class(kms_key_spec)(kms_key_id, crypto_hash_algorithm(kms_key_spec)),
        crypto_hash_class(kms_key_spec),
    )
