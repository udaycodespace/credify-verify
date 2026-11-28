<p align="center">
  <img src="banner.svg" alt="Credify Verify" width="100%">
</p>

<p align="center">
  <img alt="stack" src="https://img.shields.io/badge/stack-HTML%20%C2%B7%20CSS%20%C2%B7%20JS-0f766e?style=flat-square">
  <img alt="signature" src="https://img.shields.io/badge/signature-RSA--PSS%20PS256-2563eb?style=flat-square">
  <img alt="backend" src="https://img.shields.io/badge/backend-none-7c3aed?style=flat-square">
  <img alt="uploads" src="https://img.shields.io/badge/data%20uploaded-zero-16a34a?style=flat-square">
</p>

Credify Verify is a standalone web app that checks certificates issued by [Credify](https://github.com/udaycodespace/credify). Scan the QR on a certificate and your browser verifies the issuer's signature. No server, no login, no upload.

## How it fits

```mermaid
flowchart LR
    A([Credify<br/>issues + signs]):::issue --> B[Certificate<br/>with QR]:::doc
    B --> C([Employer<br/>scans QR]):::user
    C --> D{{Credify Verify<br/>checks in browser}}:::verify
    K[(trusted_issuers.json<br/>public keys)]:::keys --> D
    D -->|all checks pass| E[Verified]:::ok
    D -->|any check fails| F[Not verified]:::bad

    classDef issue fill:#dbeafe,stroke:#2563eb,color:#1e3a8a
    classDef doc fill:#fef3c7,stroke:#d97706,color:#78350f
    classDef user fill:#ede9fe,stroke:#7c3aed,color:#4c1d95
    classDef verify fill:#ccfbf1,stroke:#0f766e,color:#134e4a,stroke-width:2px
    classDef keys fill:#e2e8f0,stroke:#475569,color:#0f172a
    classDef ok fill:#dcfce7,stroke:#16a34a,color:#14532d
    classDef bad fill:#fee2e2,stroke:#dc2626,color:#7f1d1d
```

## Verification steps

```mermaid
sequenceDiagram
    autonumber
    actor U as Verifier
    participant S as Scan page
    participant V as verify.js
    participant K as Issuer keys

    U->>S: Scan QR or paste link
    S->>V: QR text
    rect rgb(204, 251, 241)
    V->>K: Look up issuer key
    V->>V: Check RSA-PSS signature
    V->>V: Match credential ID
    V->>V: Match details digest
    end
    rect rgb(254, 243, 199)
    V->>V: Check 48 hour freshness
    end
    alt every check passes
        V-->>U: Verified, with details
    else a check fails
        V-->>U: Not verified, with reason
    end
```

## Checks

| Check | Fails when | Outcome |
|:--|:--|:--|
| Token format | `qk` is not a three-part signed token | 🔴 Rejected |
| Trusted issuer | `iss` is not in `trusted_issuers.json` | 🔴 Rejected |
| Signature | RSA-PSS does not verify against the issuer key | 🔴 Rejected |
| Credential ID | `cid` in the token differs from `id` in the link | 🔴 Rejected |
| Details intact | SHA-256 of `qd` differs from the signed `pd` | 🔴 Rejected |
| Freshness | QR is older than 48 hours | 🟠 Verified, flagged as old |
| Host | Link host is not on the known list | ⚪ Shown for information only |

## States

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Scanning
    Scanning --> Checking: QR found
    Scanning --> Scanning: 20s timeout, retry
    Checking --> Verified: all pass, under 48h
    Checking --> Old: all pass, over 48h
    Checking --> Rejected: any check fails
    Verified --> [*]
    Old --> [*]
    Rejected --> Scanning: scan again

    classDef good fill:#dcfce7,stroke:#16a34a,color:#14532d
    classDef warn fill:#fef3c7,stroke:#d97706,color:#78350f
    classDef bad fill:#fee2e2,stroke:#dc2626,color:#7f1d1d
    class Verified good
    class Old warn
    class Rejected bad
```

## QR format

The QR holds a link with these parameters.

| Param | Required | Meaning |
|:--|:--:|:--|
| `id` | ✅ | Credential ID |
| `qk` | ✅ | Signed token, `header.payload.signature`, base64url |
| `qd` | | Credential details, base64url JSON, optionally gzip |
| `gt` | | Generated-at time in Unix seconds |

Token claims used: `iss` issuer DID, `cid` credential ID, `pd` SHA-256 of the details text, and optionally `gt` or `iat` for a signed timestamp. A signed timestamp is preferred over the unsigned `gt` in the link.

## Project

| Path | Purpose |
|:--|:--|
| `index.html` | Home |
| `pages/scan.html` | Camera scan and paste-link fallback |
| `pages/result.html` | Verified result, details and checks |
| `pages/rejected.html` | Failure reason and checks |
| `pages/info/` | Privacy, how it works, help |
| `assets/js/verify.js` | Parsing, crypto and verification, no DOM code |
| `assets/js/ui.js` | Page behaviour and rendering |
| `assets/js/issuers-fallback.js` | Built-in issuer keys if the JSON cannot load |
| `assets/data/trusted_issuers.json` | Issuer registry |
| `assets/logo.svg`, `banner.svg` | Brand assets |

## Run

Camera access needs HTTPS or `localhost`.

```bash
python -m http.server 8000
```

Open `http://localhost:8000`. Any static host works.

## Add an issuer

Add an entry to `assets/data/trusted_issuers.json` and mirror it in `assets/js/issuers-fallback.js`.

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

## Built with

| Need | Used |
|:--|:--|
| Signature check | Web Crypto API |
| QR reading | [ZXing](https://github.com/zxing-js/library) 0.21.3 |
| Gzip fallback | [pako](https://github.com/nodeca/pako) 2.1.0 |
| Result handoff | `sessionStorage`, cleared when the tab closes |

## Limits

| Limit | Detail |
|:--|:--|
| Network on first load | The two libraries come from a CDN. Vendor them for fully offline use |
| Unsigned timestamp | If the token has no `gt` or `iat`, freshness uses the link value, which is not signed |
| Identity | A pass proves the issuer signed it, not that the person showing it is the holder |

## Related Project

[**Credify**](https://github.com/udaycodespace/credify) is the certificate issuing application. Credify Verify validates certificates issued through it.
