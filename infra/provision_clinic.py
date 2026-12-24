"""Provision Local Root CA, CRL, central server keys, and clinic certificates for gramcare.

Security invariant: Never print private keys, passwords, JWT secrets, or other secret
values to stdout or stderr. Only log created, skipped, or revoked file paths and status.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import secrets
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

REPO_ROOT = Path(__file__).resolve().parent.parent
CERTS_DIR = REPO_ROOT / "infra" / "certs"
CA_KEY_PATH = CERTS_DIR / "ca.key"
CA_CERT_PATH = CERTS_DIR / "ca.crt"
CRL_DIR = CERTS_DIR / "crl"
CRL_PATH = CRL_DIR / "ca.crl"
SERVER_DIR = CERTS_DIR / "server"
SERVER_KEY_PATH = SERVER_DIR / "server.key"
SERVER_CERT_PATH = SERVER_DIR / "server.crt"
CENTRAL_ENC_KEY_PATH = SERVER_DIR / "central_enc.key"
CENTRAL_ENC_PUB_PATH = SERVER_DIR / "central_enc_pub.pem"
CENTRAL_ENV_PATH = CERTS_DIR / "central.env"
REGISTRY_PATH = CERTS_DIR / "registry.json"
BACKUPS_DIR = REPO_ROOT / "backups"

CLINIC_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")
LEAF_VALIDITY_DAYS = 825
CA_VALIDITY_DAYS = 3650
CRL_VALIDITY_DAYS = 365
CLOCK_SKEW_BUFFER = timedelta(minutes=5)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def validate_clinic_id(clinic_id: str) -> str:
    if not CLINIC_ID_PATTERN.fullmatch(clinic_id):
        raise ValueError(
            "Invalid clinic ID. Use 1-63 alphanumeric characters, hyphens, or underscores, "
            "starting with an alphanumeric character."
        )
    return clinic_id


def restrict_permissions(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def write_private_key(path: Path, key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pem_bytes = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path.write_bytes(pem_bytes)
    restrict_permissions(path)


def write_certificate(path: Path, cert: x509.Certificate) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def load_private_key(path: Path) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise TypeError(f"Expected EC private key in {path}")
    return key


def load_certificate(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(path.read_bytes())


def generate_ec_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def load_registry() -> dict:
    if REGISTRY_PATH.exists():
        data = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
        data.setdefault("crl_number", 1)
        data.setdefault("clinics", {})
        return data
    return {"crl_number": 1, "clinics": {}}


def save_registry(registry: dict) -> None:
    REGISTRY_PATH.parent.mkdir(parents=True, exist_ok=True)
    REGISTRY_PATH.write_text(json.dumps(registry, indent=2) + "\n", encoding="utf-8")


def build_and_write_crl(
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    registry: dict,
    *,
    increment_number: bool,
) -> None:
    CRL_DIR.mkdir(parents=True, exist_ok=True)
    if increment_number:
        registry["crl_number"] = int(registry.get("crl_number", 0)) + 1
    crl_number = max(1, int(registry.get("crl_number", 1)))
    registry["crl_number"] = crl_number

    now = utc_now()
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now - CLOCK_SKEW_BUFFER)
        .next_update(now + timedelta(days=CRL_VALIDITY_DAYS))
        .add_extension(x509.CRLNumber(crl_number), critical=False)
    )

    for clinic_entries in registry.get("clinics", {}).values():
        for cert_kind in ("mtls", "bundle_sign"):
            for entry in clinic_entries.get(cert_kind, []):
                revoked_at = entry.get("revoked_at")
                if not revoked_at:
                    continue
                revoked_dt = datetime.fromisoformat(revoked_at)
                if revoked_dt.tzinfo is None:
                    revoked_dt = revoked_dt.replace(tzinfo=timezone.utc)
                revoked_cert = (
                    x509.RevokedCertificateBuilder()
                    .serial_number(int(entry["serial"]))
                    .revocation_date(revoked_dt)
                    .build()
                )
                builder = builder.add_revoked_certificate(revoked_cert)

    crl = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
    CRL_PATH.write_bytes(crl.public_bytes(serialization.Encoding.PEM))


def ensure_root_ca() -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    if CA_KEY_PATH.exists() and CA_CERT_PATH.exists():
        print(f"[skipped] {CA_KEY_PATH}")
        print(f"[skipped] {CA_CERT_PATH}")
        return load_private_key(CA_KEY_PATH), load_certificate(CA_CERT_PATH)

    if CA_KEY_PATH.exists() != CA_CERT_PATH.exists():
        raise RuntimeError(
            "Incomplete Root CA state detected (only one of ca.key / ca.crt exists). "
            "Resolve manually before continuing."
        )

    ca_key = generate_ec_key()
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "gramcare"),
            x509.NameAttribute(NameOID.COMMON_NAME, "gramcare Local Root CA"),
        ]
    )
    now = utc_now()
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - CLOCK_SKEW_BUFFER)
        .not_valid_after(now + timedelta(days=CA_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    write_private_key(CA_KEY_PATH, ca_key)
    write_certificate(CA_CERT_PATH, ca_cert)
    print(f"[created] {CA_KEY_PATH}")
    print(f"[created] {CA_CERT_PATH}")
    return ca_key, ca_cert


def ensure_initial_crl(
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    registry: dict,
) -> None:
    if CRL_PATH.exists():
        print(f"[skipped] {CRL_PATH}")
        return
    build_and_write_crl(ca_key, ca_cert, registry, increment_number=False)
    save_registry(registry)
    print(f"[created] {CRL_PATH}")


def ensure_central_server_cert(
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
) -> None:
    SERVER_DIR.mkdir(parents=True, exist_ok=True)
    if SERVER_KEY_PATH.exists() and SERVER_CERT_PATH.exists():
        print(f"[skipped] {SERVER_KEY_PATH}")
        print(f"[skipped] {SERVER_CERT_PATH}")
        return

    if SERVER_KEY_PATH.exists() != SERVER_CERT_PATH.exists():
        raise RuntimeError(
            "Incomplete central server cert state detected (only one of server.key / server.crt exists)."
        )

    server_key = generate_ec_key()
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "gramcare"),
            x509.NameAttribute(NameOID.COMMON_NAME, "central-proxy"),
        ]
    )
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName("central-proxy"),
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        ]
    )
    now = utc_now()
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - CLOCK_SKEW_BUFFER)
        .not_valid_after(now + timedelta(days=LEAF_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(san, critical=False)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    write_private_key(SERVER_KEY_PATH, server_key)
    write_certificate(SERVER_CERT_PATH, server_cert)
    print(f"[created] {SERVER_KEY_PATH}")
    print(f"[created] {SERVER_CERT_PATH}")


def ensure_central_encryption_keypair() -> None:
    SERVER_DIR.mkdir(parents=True, exist_ok=True)
    if CENTRAL_ENC_KEY_PATH.exists() and CENTRAL_ENC_PUB_PATH.exists():
        print(f"[skipped] {CENTRAL_ENC_KEY_PATH}")
        print(f"[skipped] {CENTRAL_ENC_PUB_PATH}")
        return

    if CENTRAL_ENC_KEY_PATH.exists() != CENTRAL_ENC_PUB_PATH.exists():
        raise RuntimeError(
            "Incomplete central encryption keypair detected "
            "(only one of central_enc.key / central_enc_pub.pem exists)."
        )

    enc_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    pub_bytes = enc_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    write_private_key(CENTRAL_ENC_KEY_PATH, enc_key)
    CENTRAL_ENC_PUB_PATH.write_bytes(pub_bytes)
    print(f"[created] {CENTRAL_ENC_KEY_PATH}")
    print(f"[created] {CENTRAL_ENC_PUB_PATH}")


def ensure_central_env() -> None:
    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    if CENTRAL_ENV_PATH.exists():
        print(f"[skipped] {CENTRAL_ENV_PATH}")
        return

    postgres_password = secrets.token_hex(24)
    content = (
        "POSTGRES_USER=gramcare\n"
        f"POSTGRES_PASSWORD={postgres_password}\n"
        "POSTGRES_DB=gramcare_central\n"
    )
    CENTRAL_ENV_PATH.write_text(content, encoding="utf-8")
    restrict_permissions(CENTRAL_ENV_PATH)
    print(f"[created] {CENTRAL_ENV_PATH}")


def record_serial(registry: dict, clinic_id: str, cert_kind: str, cert: x509.Certificate) -> bool:
    clinic_record = registry.setdefault("clinics", {}).setdefault(
        clinic_id,
        {"mtls": [], "bundle_sign": []},
    )
    entries = clinic_record.setdefault(cert_kind, [])
    serial_str = str(cert.serial_number)
    if any(str(item.get("serial")) == serial_str for item in entries):
        return False

    entries.append(
        {
            "serial": serial_str,
            "serial_hex": format(cert.serial_number, "X"),
            "issued_at": utc_now().isoformat(),
            "revoked_at": None,
        }
    )
    return True


def sign_leaf_cert(
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    common_name: str,
    key_usage: x509.KeyUsage,
    eku_oids: list[x509.ObjectIdentifier],
    san: x509.SubjectAlternativeName | None = None,
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    leaf_key = generate_ec_key()
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "gramcare"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    now = utc_now()
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - CLOCK_SKEW_BUFFER)
        .not_valid_after(now + timedelta(days=LEAF_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(key_usage, critical=True)
        .add_extension(x509.ExtendedKeyUsage(eku_oids), critical=False)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
    )
    if san is not None:
        builder = builder.add_extension(san, critical=False)

    leaf_cert = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
    return leaf_key, leaf_cert


def provision_clinic(
    clinic_id: str,
    lan_ip: str | None,
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    registry: dict,
) -> None:
    clinic_dir = CERTS_DIR / clinic_id
    backup_dir = BACKUPS_DIR / clinic_id
    clinic_dir.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)
    print(f"[ensured] {backup_dir}")

    registry_changed = False

    # 1. mTLS client authentication certificate (CLIENT_AUTH only)
    mtls_key_path = clinic_dir / "mtls.key"
    mtls_cert_path = clinic_dir / "mtls.crt"
    if mtls_key_path.exists() and mtls_cert_path.exists():
        print(f"[skipped] {mtls_key_path}")
        print(f"[skipped] {mtls_cert_path}")
        mtls_cert = load_certificate(mtls_cert_path)
    elif mtls_key_path.exists() != mtls_cert_path.exists():
        raise RuntimeError(f"Incomplete mTLS keypair state in {clinic_dir}")
    else:
        mtls_key, mtls_cert = sign_leaf_cert(
            ca_key,
            ca_cert,
            common_name=clinic_id,
            key_usage=x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            eku_oids=[ExtendedKeyUsageOID.CLIENT_AUTH],
        )
        write_private_key(mtls_key_path, mtls_key)
        write_certificate(mtls_cert_path, mtls_cert)
        print(f"[created] {mtls_key_path}")
        print(f"[created] {mtls_cert_path}")
    registry_changed = record_serial(registry, clinic_id, "mtls", mtls_cert) or registry_changed

    # 2. Bundle-signing certificate (CODE_SIGNING only; strictly NOT CLIENT_AUTH)
    sign_key_path = clinic_dir / "bundle_sign.key"
    sign_cert_path = clinic_dir / "bundle_sign.crt"
    if sign_key_path.exists() and sign_cert_path.exists():
        print(f"[skipped] {sign_key_path}")
        print(f"[skipped] {sign_cert_path}")
        sign_cert = load_certificate(sign_cert_path)
    elif sign_key_path.exists() != sign_cert_path.exists():
        raise RuntimeError(f"Incomplete bundle signing keypair state in {clinic_dir}")
    else:
        sign_key, sign_cert = sign_leaf_cert(
            ca_key,
            ca_cert,
            common_name=f"{clinic_id}-bundle-signer",
            key_usage=x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            eku_oids=[ExtendedKeyUsageOID.CODE_SIGNING],
        )
        write_private_key(sign_key_path, sign_key)
        write_certificate(sign_cert_path, sign_cert)
        print(f"[created] {sign_key_path}")
        print(f"[created] {sign_cert_path}")
    registry_changed = (
        record_serial(registry, clinic_id, "bundle_sign", sign_cert) or registry_changed
    )

    # 3. LAN HTTPS server certificate (SERVER_AUTH)
    lan_key_path = clinic_dir / "lan.key"
    lan_cert_path = clinic_dir / "lan.crt"
    if lan_key_path.exists() and lan_cert_path.exists():
        print(f"[skipped] {lan_key_path}")
        print(f"[skipped] {lan_cert_path}")
    elif lan_key_path.exists() != lan_cert_path.exists():
        raise RuntimeError(f"Incomplete LAN TLS keypair state in {clinic_dir}")
    else:
        san_entries: list[x509.GeneralName] = [
            x509.DNSName("localhost"),
            x509.DNSName(f"{clinic_id}.local"),
            x509.DNSName(clinic_id),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        ]
        if lan_ip:
            san_entries.append(x509.IPAddress(ipaddress.ip_address(lan_ip)))

        lan_key, lan_cert = sign_leaf_cert(
            ca_key,
            ca_cert,
            common_name=f"{clinic_id}.local",
            key_usage=x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            eku_oids=[ExtendedKeyUsageOID.SERVER_AUTH],
            san=x509.SubjectAlternativeName(san_entries),
        )
        write_private_key(lan_key_path, lan_key)
        write_certificate(lan_cert_path, lan_cert)
        print(f"[created] {lan_key_path}")
        print(f"[created] {lan_cert_path}")

    # Copy central RSA public key for offline bundle RSA-OAEP encryption
    clinic_enc_pub_path = clinic_dir / "central_enc_pub.pem"
    if clinic_enc_pub_path.exists():
        print(f"[skipped] {clinic_enc_pub_path}")
    else:
        shutil.copyfile(CENTRAL_ENC_PUB_PATH, clinic_enc_pub_path)
        print(f"[created] {clinic_enc_pub_path}")

    # Write clinic .env (intentionally omits SQLCIPHER_KEY)
    clinic_env_path = clinic_dir / ".env"
    if clinic_env_path.exists():
        print(f"[skipped] {clinic_env_path}")
    else:
        jwt_secret = secrets.token_hex(32)
        env_content = (
            "# SQLCIPHER_KEY is intentionally omitted; unlock node via startup passphrase.\n"
            f"CLINIC_ID={clinic_id}\n"
            f"JWT_SECRET={jwt_secret}\n"
            "CENTRAL_SYNC_URL=https://central-proxy:8443\n"
            "BACKUP_DIR=/mnt/usb-backup\n"
        )
        clinic_env_path.write_text(env_content, encoding="utf-8")
        restrict_permissions(clinic_env_path)
        print(f"[created] {clinic_env_path}")

    if registry_changed or not REGISTRY_PATH.exists():
        save_registry(registry)
        print(f"[updated] {REGISTRY_PATH}")
    else:
        print(f"[skipped] {REGISTRY_PATH}")


def revoke_clinic(
    clinic_id: str,
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    registry: dict,
) -> None:
    clinic_record = registry.get("clinics", {}).get(clinic_id)
    if not clinic_record:
        raise ValueError(f"Clinic '{clinic_id}' was not found in {REGISTRY_PATH}")

    now_iso = utc_now().isoformat()
    newly_revoked = 0
    for cert_kind in ("mtls", "bundle_sign"):
        for entry in clinic_record.get(cert_kind, []):
            if not entry.get("revoked_at"):
                entry["revoked_at"] = now_iso
                newly_revoked += 1

    build_and_write_crl(ca_key, ca_cert, registry, increment_number=True)
    save_registry(registry)
    print(
        f"[revoked] clinic={clinic_id} newly_revoked={newly_revoked} "
        f"crl={CRL_PATH} registry={REGISTRY_PATH}"
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Provision Local Root CA, CRL, central server keys, and clinic certificates for gramcare."
    )
    action_group = parser.add_mutually_exclusive_group()
    action_group.add_argument(
        "--clinic-id",
        help="Clinic identifier to provision (e.g., clinic-a).",
    )
    action_group.add_argument(
        "--revoke",
        metavar="CLINIC_ID",
        help="Revoke the clinic's mTLS and bundle-signing certificates and regenerate ca.crl.",
    )
    parser.add_argument(
        "--lan-ip",
        help="Optional IP address SAN added to the clinic's LAN HTTPS certificate.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        if args.lan_ip and not args.clinic_id:
            raise ValueError("--lan-ip can only be used together with --clinic-id.")
        if args.lan_ip:
            ipaddress.ip_address(args.lan_ip)

        if args.clinic_id:
            validate_clinic_id(args.clinic_id)
        if args.revoke:
            validate_clinic_id(args.revoke)

        registry = load_registry()
        ca_key, ca_cert = ensure_root_ca()
        ensure_initial_crl(ca_key, ca_cert, registry)
        ensure_central_server_cert(ca_key, ca_cert)
        ensure_central_encryption_keypair()
        ensure_central_env()

        if args.clinic_id:
            provision_clinic(args.clinic_id, args.lan_ip, ca_key, ca_cert, registry)
        elif args.revoke:
            revoke_clinic(args.revoke, ca_key, ca_cert, registry)
        else:
            print("[ready] Base CA, CRL, central TLS cert, RSA-3072 keypair, and central.env ensured.")
    except (ValueError, RuntimeError, TypeError) as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
