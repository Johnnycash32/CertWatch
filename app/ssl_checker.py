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
                tls_version = ssock.version()
                cipher = ssock.cipher()
                result["tls"] = {
                    "negotiated_version": tls_version,
                    "cipher": cipher,
                    "assessment_status": "completed",
                }

                # Findings - standardized severity levels per Spec 6.4
                findings = []

                # Critical: Certificate expired
                if days_remaining < 0:
                    findings.append({
                        "severity": "Critical",
                        "title": "Certificate Expired",
                        "evidence": f"Expired {-days_remaining} days ago",
                        "remediation": "Renew the certificate immediately",
                    })

                # Critical: Certificate not yet valid
                if now < not_before:
                    findings.append({
                        "severity": "Critical",
                        "title": "Certificate Not Yet Valid",
                        "evidence": f"Valid from {not_before.isoformat()}",
                        "remediation": "Wait until the certificate becomes valid or reissue it",
                    })

                # High: Hostname mismatch / untrusted chain
                if not hostname_match:
                    findings.append({
                        "severity": "High",
                        "title": "Hostname Mismatch",
                        "evidence": f"Certificate does not match {norm_host}",
                        "remediation": "Reissue certificate with correct SANs",
                    })

                # Medium: Legacy TLS 1.0/1.1
                if tls_version in ("TLSv1", "TLSv1.1"):
                    findings.append({
                        "severity": "Medium",
                        "title": "Legacy TLS Version",
                        "evidence": f"Server supports {tls_version}",
                        "remediation": "Disable TLS 1.0/1.1 and require TLS 1.2 or higher",
                    })

                # Low: Expiring soon
                if days_remaining >= 0 and days_remaining <= 7:
                    findings.append({
                        "severity": "Low",
                        "title": "Certificate Expiring Soon",
                        "evidence": f"Expires in {days_remaining} day(s)",
                        "remediation": "Renew the certificate before expiry",
                    })

                # Info: TLS 1.3 supported
                if tls_version == "TLSv1.3":
                    findings.append({
                        "severity": "Info",
                        "title": "TLS 1.3 Supported",
                        "evidence": "Server negotiated TLS 1.3",
                        "remediation": None,
                    })

                # Info: Cipher suite details
                if cipher and len(cipher) >= 2:
                    cipher_name = cipher[0] if isinstance(cipher, (tuple, list)) else str(cipher)
                    result["tls"]["cipher_suite"] = cipher_name
                    result["tls"]["cipher_bits"] = cipher[1] if isinstance(cipher, (tuple, list)) and len(cipher) > 1 else None
                    result["tls"]["cipher_version"] = cipher[2] if isinstance(cipher, (tuple, list)) and len(cipher) > 2 else None

                result["findings"] = findings

    except ssl.SSLError as e:
        result["status"] = "tls_error"
        result["error"] = f"TLS handshake failed: {str(e)}"
        result["certificate"]["chain_trusted"] = False
        # High: Untrusted / TLS error
        findings = [{
            "severity": "High",
            "title": "TLS Handshake Failed",
            "evidence": str(e),
            "remediation": "Check server SSL configuration and certificate chain",
        }]
        result["findings"] = findings
    except socket.timeout:
        result["status"] = "timeout"
        result["error"] = "Connection timed out"
    except Exception as e:
        result["status"] = "connection_error"
        result["error"] = str(e)

    result["duration_ms"] = int((time.time() - start) * 1000)
    return result


def check_ssl_tls_assessment(hostname: str, port: int = 443, timeout: float = 10.0) -> Dict[str, Any]:
    """
    Perform a deep TLS assessment including TLS 1.0/1.1 and cipher suite probing.

    Probes multiple TLS versions to identify legacy protocol support and
    cipher suite weaknesses per Spec 6.4.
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

    target_ip = safe_ips[0]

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

    # Probe TLS versions: 1.0, 1.1, 1.2, 1.3
    tls_versions = [
        ("TLSv1", ssl.PROTOCOL_TLSv1),
        ("TLSv1.1", ssl.PROTOCOL_TLSv1_1),
        ("TLSv1.2", ssl.PROTOCOL_TLSv1_2),
        ("TLSv1.3", ssl.PROTOCOL_TLS_CLIENT),
    ]

    supported_versions = []
    cipher_details = []

    for version_name, protocol in tls_versions:
        try:
            ctx = ssl.SSLContext(protocol)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((target_ip, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=norm_host) as ssock:
                    negotiated = ssock.version()
                    cipher = ssock.cipher()
                    supported_versions.append(negotiated)
                    if cipher:
                        cipher_details.append({
                            "version": negotiated,
                            "cipher": cipher[0] if isinstance(cipher, (tuple, list)) else str(cipher),
                            "bits": cipher[1] if isinstance(cipher, (tuple, list)) and len(cipher) > 1 else None,
                        })
        except Exception:
            # Version not supported
            pass

    # Now do the full check with default context
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED

    try:
        with socket.create_connection((target_ip, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=norm_host) as ssock:
                cert_der = ssock.getpeercert(binary_form=True)
                cert = x509.load_der_x509_certificate(cert_der, default_backend())

                subject = cert.subject.rfc4514_string()
                issuer = cert.issuer.rfc4514_string()
                not_before = cert.not_valid_before_utc
                not_after = cert.not_valid_after_utc
                now = datetime.now(timezone.utc)
                days_remaining = (not_after - now).days

                sans = []
                try:
                    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                    sans = san.value.get_values_for_type(x509.DNSName)
                except Exception:
                    pass

                fingerprint = cert.fingerprint(cert.signature_hash_algorithm).hex() if cert.signature_hash_algorithm else "unknown"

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
                    "hostname_match": True,
                    "chain_trusted": True,
                    "sha256_fingerprint": fingerprint,
                    "sans": sans,
                    "serial_number": str(cert.serial_number),
                    "signature_algorithm": cert.signature_algorithm_oid._name if hasattr(cert.signature_algorithm_oid, "_name") else str(cert.signature_algorithm_oid),
                }

                negotiated = ssock.version()
                cipher = ssock.cipher()
                result["tls"] = {
                    "negotiated_version": negotiated,
                    "cipher": cipher,
                    "supported_versions": supported_versions,
                    "cipher_details": cipher_details,
                    "assessment_status": "completed",
                }

                # Standardized findings per Spec 6.4
                findings = []

                # Critical: Certificate expired
                if days_remaining < 0:
                    findings.append({
                        "severity": "Critical",
                        "title": "Certificate Expired",
                        "evidence": f"Expired {-days_remaining} days ago",
                        "remediation": "Renew the certificate immediately",
                    })

                # Critical: Certificate not yet valid
                if now < not_before:
                    findings.append({
                        "severity": "Critical",
                        "title": "Certificate Not Yet Valid",
                        "evidence": f"Valid from {not_before.isoformat()}",
                        "remediation": "Wait until the certificate becomes valid or reissue it",
                    })

                # High: Legacy TLS 1.0/1.1 support
                for v in supported_versions:
                    if v in ("TLSv1", "TLSv1.1"):
                        findings.append({
                            "severity": "High",
                            "title": "Legacy TLS Version Supported",
                            "evidence": f"Server supports {v}",
                            "remediation": f"Disable {v} and require TLS 1.2 or higher",
                        })
                        break

                # Medium: No TLS 1.3
                if "TLSv1.3" not in supported_versions:
                    findings.append({
                        "severity": "Medium",
                        "title": "TLS 1.3 Not Supported",
                        "evidence": "Server does not negotiate TLS 1.3",
                        "remediation": "Enable TLS 1.3 on the server",
                    })

                # Low: Expiring soon
                if days_remaining >= 0 and days_remaining <= 7:
                    findings.append({
                        "severity": "Low",
                        "title": "Certificate Expiring Soon",
                        "evidence": f"Expires in {days_remaining} day(s)",
                        "remediation": "Renew the certificate before expiry",
                    })

                # Info: TLS 1.3 supported
                if "TLSv1.3" in supported_versions:
                    findings.append({
                        "severity": "Info",
                        "title": "TLS 1.3 Supported",
                        "evidence": "Server negotiated TLS 1.3",
                        "remediation": None,
                    })

                # Info: Weak cipher detection
                weak_ciphers = ["RC4", "DES", "3DES", "MD5", "SHA1", "EXPORT", "NULL", "anon"]
                for cd in cipher_details:
                    cname = (cd.get("cipher") or "").upper()
                    for wc in weak_ciphers:
                        if wc in cname:
                            findings.append({
                                "severity": "High",
                                "title": "Weak Cipher Suite",
                                "evidence": f"{cd['cipher']} ({cd.get('bits', '?')} bits)",
                                "remediation": f"Disable weak cipher {cd['cipher']}",
                            })
                            break

                result["findings"] = findings

    except ssl.SSLError as e:
        result["status"] = "tls_error"
        result["error"] = f"TLS handshake failed: {str(e)}"
        result["certificate"]["chain_trusted"] = False
        result["tls"] = {
            "supported_versions": supported_versions,
            "cipher_details": cipher_details,
            "assessment_status": "failed",
        }
        findings = [{
            "severity": "High",
            "title": "TLS Handshake Failed",
            "evidence": str(e),
            "remediation": "Check server SSL configuration and certificate chain",
        }]
        result["findings"] = findings
    except socket.timeout:
        result["status"] = "timeout"
        result["error"] = "Connection timed out"
    except Exception as e:
        result["status"] = "connection_error"
        result["error"] = str(e)

    result["duration_ms"] = int((time.time() - start) * 1000)
    return result
