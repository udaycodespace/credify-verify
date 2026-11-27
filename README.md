 <p align="center">
  <img src="banner.svg" alt="Credify Verify" width="100%" />
</p>

<h1 align="center">Credify Verify</h1>

<p align="center">
  <strong>Verify certificates issued by <a href="https://github.com/udaycodespace/credify">Credify</a>.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/HTML5-E34F26?style=flat-square&logo=html5&logoColor=white" alt="HTML5" />
  <img src="https://img.shields.io/badge/CSS3-1572B6?style=flat-square&logo=css3&logoColor=white" alt="CSS3" />
  <img src="https://img.shields.io/badge/JavaScript-F7DF1E?style=flat-square&logo=javascript&logoColor=black" alt="JavaScript" />
  <img src="https://img.shields.io/badge/Web_Crypto_API-2563EB?style=flat-square&logo=googlechrome&logoColor=white" alt="Web Crypto API" />
</p>

Credify Verify is a browser-based application for checking digital certificate authenticity. Scan a certificate's QR code or open its verification URL to validate the issuer's digital signature and credential data.

> [!IMPORTANT]
> Verification runs locally in the browser. No account or certificate upload is required.

## Contents

- [How It Works](#how-it-works)
- [Run Locally](#run-locally)
- [Verification Checks](#verification-checks)
- [Trusted Issuers](#trusted-issuers)
- [Project Structure](#project-structure)
- [Technology Stack](#technology-stack)

## How It Works

Credify signs a verification token when it issues a certificate. The certificate's QR code contains a verification URL with the signed token and credential data. Credify Verify reads this information, retrieves the trusted issuer's public key, and performs the verification checks.

```mermaid
flowchart TD
    A["Credify<br/>Certificate issuance"] --> B["QR Code<br/>Signed verification token"]
    B --> C["Credify Verify<br/>Read verification URL"]
    C --> D["Load trusted issuer public key"]
    D --> E["Verify signature and credential data"]
    E --> F{"Integrity checks pass?"}
    F -->|Yes| G["Certificate verified"]
    F -->|No| H["Verification failed"]

    classDef issuer fill:#dbeafe,stroke:#2563eb,color:#1e3a8a,stroke-width:2px
    classDef token fill:#fef3c7,stroke:#d97706,color:#78350f,stroke-width:2px
    classDef app fill:#cffafe,stroke:#0891b2,color:#164e63,stroke-width:2px
    classDef security fill:#ede9fe,stroke:#7c3aed,color:#4c1d95,stroke-width:2px
    classDef decision fill:#f3f4f6,stroke:#6b7280,color:#111827
    classDef success fill:#dcfce7,stroke:#16a34a,color:#14532d,stroke-width:2px
    classDef failure fill:#fee2e2,stroke:#dc2626,color:#7f1d1d,stroke-width:2px

    class A issuer
    class B token
    class C app
    class D,E security
    class F decision
    class G success
    class H failure
```

## Run Locally

**Requirements:** Python 3 and a modern browser.

Start the local server from the project directory:

```bash
python -m http.server 8000
```

Open [http://localhost:8000](http://localhost:8000).

> [!TIP]
> Use `localhost` instead of opening `index.html` directly. Camera access and the Web Crypto API require a secure context.

## Verification Checks

| Check | Method | Purpose |
|---|---|---|
| Issuer | Trusted issuer registry | Identify the certificate issuer |
| Signature | RSA-PSS (PS256) | Validate the signed token |
| Credential ID | Token and URL comparison | Confirm the credential reference |
| Payload | SHA-256 digest | Detect changes to credential data |
| Timestamp | 48-hour age check | Identify older credentials |

> [!NOTE]
> The timestamp check is informational and separate from cryptographic verification. An older certificate can still pass the signature and payload checks.

<details>
<summary><strong>View verification details</strong></summary>

The verification token uses compact JWS format:

```text
header.payload.signature
```

| Parameter | Description | Required |
|---|---|---|
| `id` | Credential ID | Yes |
| `qk` | Signed JWS token | Yes |
| `qd` | Encoded credential data | No |
| `gt` | Generation timestamp | No |

The token payload contains the issuer identifier (`iss`), credential ID (`cid`), and credential digest (`pd`).

</details>

## Trusted Issuers

The application uses `assets/data/trusted_issuers.json` to identify issuers and retrieve their public keys.

<details>
<summary><strong>View issuer registry format</strong></summary>

| Field | Description | Requirement |
|---|---|---|
| Issuer DID | Unique issuer identifier | Must match token `iss` |
| `name` | Issuer display name | Institution name |
| `algorithm` | Signature algorithm | `PS256` |
| `publicKeyPem` | Issuer public key | PEM-encoded key |

Example:

```json
{
  "version": 1,
  "issuers": {
    "did:edu:your-institution": {
      "name": "Your Institution",
      "algorithm": "PS256",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"
    }
  }
}
```

</details>

## Project Structure

<details>
<summary><strong>View project files</strong></summary>

| Path | Purpose | Details |
|---|---|---|
| `index.html` | Landing page | Verification entry point |
| `pages/scan.html` | QR scanner | Reads certificate QR codes |
| `pages/result.html` | Result page | Displays verification results |
| `pages/tampered.html` | Failure page | Displays failed verification |
| `pages/info/` | Information pages | Privacy, trust, and support |
| `assets/js/app.js` | Application logic | Scanning and verification |
| `assets/css/style.css` | Styling | Application styles |
| `assets/data/trusted_issuers.json` | Issuer registry | Trusted public keys |

</details>

## Technology Stack

| Technology | Usage |
|---|---|
| HTML, CSS, JavaScript | Application interface and logic |
| Web Crypto API | RSA-PSS and SHA-256 verification |
| ZXing | QR code scanning |
| DecompressionStream / pako | Credential data decompression |
| sessionStorage | Temporary verification state |

---

## Related Project

[**Credify**](https://github.com/udaycodespace/credify) is the certificate issuing application. Credify Verify validates certificates issued through it.
