#!/usr/bin/env python3
import os
import json
import argparse
from modules.certs.crypto import (
    create_csr_info,
    crypto_encode_private_key,
    crypto_tls_cert_signing_request,
    generate_key,
    write_key_to_disk,
    write_private_file,
)

# key algorithm names as used by AWS KMS, ML-DSA names as used by client-cert.py
key_algorithms = {
    "RSA_2048": ("rsa", 2048),
    "RSA_3072": ("rsa", 3072),
    "RSA_4096": ("rsa", 4096),
    "ECC_NIST_P256": ("ecdsa", 256),
    "ECC_NIST_P384": ("ecdsa", 384),
    "ECC_NIST_P521": ("ecdsa", 521),
    "ml-dsa-44": ("ml-dsa-44", None),
    "ml-dsa-65": ("ml-dsa-65", None),
    "ml-dsa-87": ("ml-dsa-87", None),
}
default_key_algorithm = "ECC_NIST_P384"


def load_variables_from_file(file_path):
    """
    Load the variables from a JSON file.
    """
    with open(file_path, "r", encoding="utf-8") as f:
        return json.load(f)


def dns_sans(sans):
    """
    Return Subject Alternative Names as a list of DNS names, accepting a single name as a string
    """
    if not sans:
        return None

    if isinstance(sans, str):
        return [sans]

    if isinstance(sans, list) and all(isinstance(san, str) for san in sans):
        return sans

    raise SystemExit("Error: sans must be a DNS name or a list of DNS names")


def parse_arguments():
    """
    Parse command-line arguments.
    """
    parser = argparse.ArgumentParser(description="Generate CSR and private key")
    parser.add_argument("--server", action="store_true", help="Generate server certificate (default is client)")
    parser.add_argument("--varfile", type=str, help="Path to JSON file containing CSR variables")
    parser.add_argument(
        "--destination",
        type=str,
        default=os.path.expanduser("~") + "/certs",
        help="Path to destination directory for output files (default: ~/.certs)",
    )
    parser.add_argument("--commonname", type=str, help="Common name, overrides the variables file and defaults")
    parser.add_argument(
        "--sans",
        nargs="+",
        help="DNS Subject Alternative Names, separated by spaces, overrides sans in the variables file",
    )
    parser.add_argument(
        "--keyalgo",
        default=default_key_algorithm,
        choices=list(key_algorithms),
        help=f"Key algorithm (default: {default_key_algorithm})",
    )
    parser.add_argument(
        "--name",
        type=str,
        help="Output file name without extension, written as <name>.csr and <name>-key.pem "
        "(default: server-cert-request or client-cert-request)",
    )
    return parser.parse_args()


def main():
    """
    Create test client or server Certificate Signing Request (CSR) for default Serverless CA environment
    """

    # parse arguments
    args = parse_arguments()

    # set variables
    if args.varfile:
        variables = load_variables_from_file(args.varfile)
    else:
        # default values
        variables = {
            "common_name": "Cloud Engineer",
            "country": "GB",
            "locality": "London",
            "state": "England",
            "organization": "Serverless Inc",
            "organizational_unit": "Security Operations",
        }

    if args.server and not args.varfile:
        variables["common_name"] = "server.example.com"

    if args.commonname:
        variables["common_name"] = args.commonname

    common_name = variables["common_name"]
    sans = dns_sans(args.sans or variables.get("sans"))

    if not os.path.exists(args.destination):
        print(f"Creating directory {args.destination}")
        os.makedirs(args.destination)

    output_name = args.name or ("server-cert-request" if args.server else "client-cert-request")
    output_path_cert_key = f"{args.destination}/{output_name}-key.pem"
    output_path_csr = f"{args.destination}/{output_name}.csr"

    # create private key
    algorithm, key_length = key_algorithms[args.keyalgo]
    private_key = generate_key(algorithm, key_length)
    write_key_to_disk(private_key, output_path_cert_key)

    # create CSR
    csr_info = create_csr_info(
        common_name,
        variables["country"],
        variables["locality"],
        variables["organization"],
        variables["organizational_unit"],
        variables["state"],
    )
    csr_pem = crypto_tls_cert_signing_request(private_key, csr_info, sans)

    # write CSR to file
    print(f"Certificate requested for {common_name}")
    if sans:
        print(f"Subject Alternative Names: {', '.join(sans)}")

    if output_path_csr:
        with open(output_path_csr, "w", encoding="utf-8") as f:
            f.write(csr_pem.decode("utf-8"))
            print(f"Certificate request written to {output_path_csr}")

    # write private key to file
    key_data = crypto_encode_private_key(private_key)
    if output_path_cert_key:
        write_private_file(output_path_cert_key, key_data)
        print(f"Private key written to {output_path_cert_key}")


if __name__ == "__main__":
    main()
