#!/usr/bin/env python3
"""
certlint — check SSL/TLS certificates for expiry, chain issues.

Usage:
  certlint check <hostname>                    Check cert for a hostname
  certlint check --port 8443 <hostname>        Check on a custom port
  certlint check --days 30 <hostname>          Warn if expiry within N days
  certlint batch <file>                        Check multiple hosts from a file (Pro only)
  certlint watch <hostname>                    Watch mode with alerts (Pro only)
  certlint --pro                               Show pro upgrade wallet addresses
  certlint --version                           Show version
  certlint --help                              Show this help
"""

import argparse
import socket
import ssl
import sys
import time
from datetime import datetime, timezone
from typing import Optional, Tuple, List

VERSION = "1.0.0"

PRO_WALLETS = {
    "ETH/Arbitrum": "0xCCB45f967133BfA2a15300dFB9f11b838c717Aa7",
    "SOL":          "5au1npXjnAJzAaUZPJjocmguvKfeQAqZDcj1L2uW8b1a",
}

PRO_PRICE = "$3-5 one-time"

RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
GREEN = "\033[92m"
DIM = "\033[2m"
BOLD = "\033[1m"
RESET = "\033[0m"


def show_pro():
    """Display pro upgrade information and wallet addresses."""
    print(f"{BOLD}{CYAN}╔══════════════════════════════════════════╗{RESET}")
    print(f"{BOLD}{CYAN}║       certlint Pro Upgrade               ║{RESET}")
    print(f"{BOLD}{CYAN}╚══════════════════════════════════════════╝{RESET}")
    print()
    print(f"  {BOLD}Price:{RESET} {PRO_PRICE}")
    print()
    print(f"  {BOLD}Pro Features:{RESET}")
    print(f"  {GREEN}✦{RESET} Batch checking — scan hundreds of hosts from a file")
    print(f"  {GREEN}✦{RESET} Watch mode — continuous monitoring with configurable interval")
    print(f"  {GREEN}✦{RESET} Alerting — exit codes, webhook, and email notifications")
    print(f"  {GREEN}✦{RESET} JSON export for integration with monitoring systems")
    print(f"  {GREEN}✦{RESET} TLS version and cipher suite auditing")
    print(f"  {GREEN}✦{RESET} Certificate transparency log checking")
    print()
    print(f"  {BOLD}To upgrade, send {PRO_PRICE} to:{RESET}")
    print()
    for chain, addr in PRO_WALLETS.items():
        print(f"  {YELLOW}{chain:>14}{RESET}: {addr}")
    print()
    print(f"  {DIM}After payment, email tx hash to pro@certlint.dev{RESET}")
    print(f"  {DIM}Include your ETH/SOL address for license key generation.{RESET}")
    print()


def get_cert(hostname: str, port: int = 443, timeout: int = 10) -> Tuple[Optional[dict], Optional[str]]:
    """Connect to host and retrieve certificate info."""
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                tls_version = ssock.version()

                return {
                    "cert": cert,
                    "cipher": cipher,
                    "tls_version": tls_version,
                }, None
    except socket.gaierror:
        return None, f"DNS resolution failed for {hostname}"
    except socket.timeout:
        return None, f"Connection timed out to {hostname}:{port}"
    except ConnectionRefusedError:
        return None, f"Connection refused to {hostname}:{port}"
    except ssl.SSLCertVerificationError as e:
        return None, f"Certificate verification failed: {e.verify_message}"
    except ssl.SSLError as e:
        return None, f"SSL error: {e}"
    except OSError as e:
        return None, f"Network error: {e}"


def parse_cert_expiry(cert: dict) -> Optional[datetime]:
    """Parse the notAfter date from a certificate dict."""
    not_after_str = cert.get("notAfter")
    if not not_after_str:
        return None

    # Try RFC 1123 format first, then fall back
    for fmt in ["%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"]:
        try:
            return datetime.strptime(not_after_str, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def parse_cert_issuer(cert: dict) -> str:
    """Get a human-readable issuer string."""
    issuer = cert.get("issuer", [])
    org = ""
    cn = ""
    for item in issuer:
        for key, val in item:
            if key == "organizationName":
                org = val
            elif key == "commonName":
                cn = val
    return org or cn or "Unknown"


def parse_sans(cert: dict) -> List[str]:
    """Extract Subject Alternative Names."""
    ext = cert.get("subjectAltName", [])
    return [name for _, name in ext]


def check_host(hostname: str, port: int = 443, warn_days: int = 30) -> int:
    """Check a single host and print certificate info. Returns exit code."""
    print(f"{BOLD}{CYAN}═══ certlint v{VERSION} ═══{RESET}\n")
    print(f"{BOLD}Checking:{RESET} {hostname}:{port}")
    print()

    info, error = get_cert(hostname, port)

    if error or info is None:
        print(f"{RED}✗ {error}{RESET}")
        return 1

    cert = info["cert"]
    tls_ver = info["tls_version"]

    if not cert:
        print(f"{RED}✗ No certificate returned{RESET}")
        return 1

    # Subject
    subject = cert.get("subject", [])
    cn = ""
    for item in subject:
        for key, val in item:
            if key == "commonName":
                cn = val
                break

    # Issuer
    issuer_str = parse_cert_issuer(cert)

    # Validity
    not_before_str = cert.get("notBefore", "Unknown")
    not_after_str = cert.get("notAfter", "Unknown")
    expires = parse_cert_expiry(cert)

    # SANs
    sans = parse_sans(cert)

    # Serial
    serial = cert.get("serialNumber", "Unknown")

    print(f"  {BOLD}Subject CN:{RESET}    {cn}")
    print(f"  {BOLD}Issuer:{RESET}        {issuer_str}")
    print(f"  {BOLD}Serial:{RESET}        {serial}")
    print(f"  {BOLD}TLS Version:{RESET}    {tls_ver}")
    print(f"  {BOLD}Valid from:{RESET}     {not_before_str}")
    print(f"  {BOLD}Valid until:{RESET}    {not_after_str}")
    print()

    # Expiry check
    exit_code = 0
    if expires:
        now = datetime.now(timezone.utc)
        remaining = expires - now

        if remaining.total_seconds() < 0:
            print(f"  {RED}{BOLD}✗ EXPIRED{RESET} — certificate expired "
                  f"{-remaining.days} days ago")
            exit_code = 2
        elif remaining.days <= warn_days:
            print(f"  {YELLOW}{BOLD}⚠ EXPIRING SOON{RESET} — {remaining.days} days remaining")
            exit_code = 1
        else:
            print(f"  {GREEN}{BOLD}✓ Valid{RESET} — {remaining.days} days remaining")
    else:
        print(f"  {YELLOW}⚠ Could not parse expiry date{RESET}")

    print()

    # SANs
    if sans:
        print(f"  {BOLD}SANs ({len(sans)}):{RESET}")
        for san in sans[:10]:
            print(f"    {DIM}{san}{RESET}")
        if len(sans) > 10:
            print(f"    {DIM}... and {len(sans) - 10} more{RESET}")

    print()
    return exit_code


def pro_batch(filepath: str):
    """Pro feature: batch check hosts. Not available in free version."""
    print(f"{RED}{BOLD}Pro feature not available in free version.{RESET}")
    print(f"{DIM}The 'batch' command requires certlint Pro.{RESET}")
    print()
    show_pro()
    sys.exit(1)


def pro_watch(hostname: str):
    """Pro feature: watch mode. Not available in free version."""
    print(f"{RED}{BOLD}Pro feature not available in free version.{RESET}")
    print(f"{DIM}The 'watch' command requires certlint Pro.{RESET}")
    print()
    show_pro()
    sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="certlint — check SSL/TLS certificates for expiry, chain issues",
        add_help=False,
    )
    parser.add_argument("command", nargs="?", default=None,
                        help="Command: check, batch, watch")
    parser.add_argument("target", nargs="?", default=None,
                        help="Hostname or file path")
    parser.add_argument("--port", type=int, default=443,
                        help="Port to connect on (default: 443)")
    parser.add_argument("--days", type=int, default=30,
                        help="Warn if expiring within N days (default: 30)")
    parser.add_argument("--pro", action="store_true",
                        help="Show pro upgrade information")
    parser.add_argument("--version", action="store_true",
                        help="Show version")
    parser.add_argument("--help", action="store_true",
                        help="Show help")

    args = parser.parse_args()

    if args.help:
        print(__doc__)
        sys.exit(0)

    if args.version:
        print(f"certlint v{VERSION}")
        sys.exit(0)

    if args.pro:
        show_pro()
        sys.exit(0)

    if args.command is None:
        print(__doc__)
        sys.exit(0)

    command = args.command.lower()

    if command == "check":
        if args.target is None:
            print(f"{RED}Error: hostname required for 'check' command{RESET}")
            print("Usage: certlint check <hostname> [--port PORT] [--days N]")
            sys.exit(1)
        exit_code = check_host(args.target, args.port, args.days)
        sys.exit(exit_code)

    elif command == "batch":
        if args.target is None:
            print(f"{RED}Error: file path required for 'batch' command{RESET}")
            sys.exit(1)
        pro_batch(args.target)

    elif command == "watch":
        if args.target is None:
            print(f"{RED}Error: hostname required for 'watch' command{RESET}")
            sys.exit(1)
        pro_watch(args.target)

    else:
        print(f"{RED}Unknown command: {command}{RESET}")
        print(__doc__)
        sys.exit(1)


if __name__ == "__main__":
    main()
