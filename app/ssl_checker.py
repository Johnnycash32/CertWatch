"""
SSL/TLS checker with mandatory SSRF and hostname protections.

Implements requirements from CertWatch specification section 6 and 11.1.
"""
import socket
import ssl
import ipaddress
import time
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List
from urllib.parse import urlparse
import idna

from cryptography import x509
from cryptography.hazmat.backends import default_backend


# Private / reserved ranges that must never be contacted
FORBIDDEN_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    # IPv6
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
]


def is_ip_forbidden(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            return True
        for net in FORBIDDEN_NETWORKS:
            if ip in net:
                return True
        return False
    except ValueError:
        return True


def normalize_hostname(raw: str) -> str:
    """Normalize and validate hostname. Reject URLs, userinfo, etc."""
    if not raw or not isinstance(raw, str):
        raise ValueError("Hostname is required")

    raw = raw.strip().lower()

    # Reject if it looks like a URL
    if "://" in raw or raw.startswith("//"):
        raise ValueError("Provide a hostname only, not a full URL")

    if "@" in raw or raw.startswith(".") or raw.endswith(".") or " " in raw:
        raise ValueError("Invalid hostname")

    # IDNA
    try:
        encoded = idna.encode(raw).decode("ascii")
    except Exception:
        raise ValueError("Invalid internationalized domain name")

    if len(encoded) > 253:
        raise ValueError("Hostname too long")

    return encoded


def resolve_and_validate(hostname: str, port: int = 443) -> List[str]:
    """Resolve hostname and return only public IP addresses. Raise if none safe."""
    try:
        # Get all A/AAAA
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise ValueError(f"DNS resolution failed: {e}")

    safe_ips = []
    for info in infos:
        ip = info[4][0]
        if not is_ip_forbidden(ip):
            safe_ips.append(ip)

    if not safe_ips:
        raise ValueError("No public IP addresses found for hostname (possible SSRF attempt or private target)")

    return list(set(safe_ips))  # unique


def check_ssl(hostname: str, port: int = 443, timeout: float = 10.0) -> Dict[str, Any]:
    """
    Perform a safe SSL/TLS check.

    Returns a structured result matching the CertWatch response shape.
    """
    start = time.time()
    request_id = f"req_{int(start * 1000)}"

    try:
        norm_host = normalize_hostname(hostname)
    except ValueError as e:
        return {
            "id": None,
            "domain": hostname,
            "port": port,
            "status": "invalid_request",
            "error": str(e),
            "request_id": request_id,
            "duration_ms": int((time.time() - start) * 1000),
        }

    try:
        safe_ips = resolve_and_validate(norm_host, port)
    except ValueError as e:
        return {
            "id": None,
            "domain": norm_host,
            "port": port,
            "status": "dns_error",
            "error": str(e),
            "request_id": request_id,
            "duration_ms": int((time.time() - start) * 1000),
        }

    # Use the first safe IP
    target_ip = safe_ips[0]

    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED

    result = {
        "id": None,
        "domain": norm_host,
        "port": port,
        "checked_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "status": "unknown",
        "certificate": {},
        "tls": {},
        "findings": [],
        "request_id": request_id,
        "resolved_ips": safe_ips,
    }

    try:
        with socket.create_connection((target_ip, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=norm_host) as ssock:
                cert_der = ssock.getpeercert(binary_form=True)
                cert = x509.load_der_x509_certificate(cert_der, default_backend())

                # Basic info
                subject = cert.subject.rfc4514_string()
                issuer = cert.issuer.rfc4514_string()
                not_before = cert.not_valid_before_utc
                not_after = cert.not_valid_after_utc
                now = datetime.now(timezone.utc)
                days_remaining = (not_after - now).days

                # SANs
                sans = []
                try:
                    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                    sans = san.value.get_values_for_type(x509.DNSName)
                except Exception:
                    pass

                # Hostname match (ssl context already checked, but we record)
                hostname_match = True  # if we got here with check_hostname=True

                # Fingerprint
                fingerprint = cert.fingerprint(cert.signature_hash_algorithm).hex() if cert.signature_hash_algorithm else "unknown"

                # Status
                if now < not_before:
                    status = "not_yet_valid"
                elif now > not_after:
                    status = "expired"
                else:
                    status = "valid"

                result["status"] = status
                result["certificate"] = {
                    "subject": subject,
                    "issuer": issuer,
                    "not_before": not_before.isoformat().replace("+00:00", "Z"),
                    "not_after": not_after.isoformat().replace("+00:00", "Z"),
                    "days_remaining": days_remaining,
                    "hostname_match": hostname_match,
                    "chain_trusted": True,  # because verify_mode=CERT_REQUIRED succeeded
                    "sha256_fingerprint": fingerprint,
                    "sans": sans,
                    "serial_number": str(cert.serial_number),
                    "signature_algorithm": cert.signature_algorithm_oid._name if hasattr(cert.signature_algorithm_oid, "_name") else str(cert.signature_algorithm_oid),
                }

                # TLS info
                result["tls"] = {
                    "negotiated_version": ssock.version(),
                    "cipher": ssock.cipher(),
                    "assessment_status": "completed",
                }

                # Findings
                findings = []
                if days_remaining <= 7:
                    findings.append({
                        "severity": "low",
                        "title": "Certificate expiring soon",
                        "evidence": f"Expires in {days_remaining} days",
                        "remediation": "Renew the certificate before expiry",
                    })
                if days_remaining < 0:
                    findings.append({
                        "severity": "critical",
                        "title": "Certificate expired",
                        "evidence": f"Expired {-days_remaining} days ago",
                        "remediation": "Renew the certificate immediately",
                    })

                result["findings"] = findings

    except ssl.SSLError as e:
        result["status"] = "tls_error"
        result["error"] = f"TLS handshake failed: {str(e)}"
        result["certificate"]["chain_trusted"] = False
    except socket.timeout:
        result["status"] = "timeout"
        result["error"] = "Connection timed out"
    except Exception as e:
        result["status"] = "connection_error"
        result["error"] = str(e)

    result["duration_ms"] = int((time.time() - start) * 1000)
    return result
