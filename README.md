# certlint

**Check SSL/TLS certificates for expiry, chain issues.** Single-file Python, zero dependencies. Connects to any host:port, retrieves the TLS certificate, and reports validity, issuer, SANs, and expiry status.

## Install

```bash
curl -O https://raw.githubusercontent.com/milishiajay/certlint/main/certlint.py
chmod +x certlint.py
sudo mv certlint.py /usr/local/bin/certlint
```

Or clone and run directly:

```bash
git clone https://github.com/milishiajay/certlint.git
cd certlint
python3 certlint.py --help
```

## Quick Start

```bash
# Check a website's certificate
certlint check github.com

# Check on a custom port
certlint check --port 8443 my-internal-service.local

# Warn if certificate expires within 60 days
certlint check --days 60 example.com
```

Exit codes:
- `0` — certificate is valid
- `1` — certificate is expiring within the warning window
- `2` — certificate has expired

## Pro Upgrade — $3-5 one-time

Unlock batch checking (scan hundreds of hosts from a file), watch mode with continuous monitoring, alerting (webhook + email), JSON export, TLS version and cipher suite auditing, and certificate transparency log checking.

Send $3-5 to one of these addresses, then email the transaction hash to `pro@certlint.dev`:

- **ETH / Arbitrum:** `0xCCB45f967133BfA2a15300dFB9f11b838c717Aa7`
- **SOL:** `5au1npXjnAJzAaUZPJjocmguvKfeQAqZDcj1L2uW8b1a`

Include your wallet address for license key generation.

Run `certlint --pro` anytime to see these addresses.

## Requirements

- Python 3.8+
- No pip dependencies (stdlib only)
