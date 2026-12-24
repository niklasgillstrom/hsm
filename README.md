# HSM Attestation Reference Implementation for Swish

Reference implementation for verification of HSM attestation in Swish certificate requests according to DORA/Cybersecurity Act.

## Documentation map

| Document | Audience | Purpose |
| --- | --- | --- |
| `README.md` (this file) | Everyone | Architecture, flow, supported vendors, build instructions |
| `INTEGRATION_GUIDE.md` | FE systems / integration engineer | How to wire this pattern into the FE's existing certificate-issuance pipeline: what's reusable, what adapters the FE must implement, configuration, audit/retention obligations, pre-production checklist |
| `PEER_REVIEW_GUIDE.md` | Academic peer reviewer | What the repo is and isn't, build-and-test, reproducible assertions, known limitations |
| `THREAT_MODEL.md` | Security reviewer, peer reviewer | Adversary model, mitigations, residual risks |
| `CROSS_REFERENCE.md` | Peer reviewer, deployer | Article-claim ↔ code-path mapping; honest GAP flags for what is and is not yet executable. Identical in all three repositories. |

The companion repository `gatekeeper` carries the supervisory side and includes its own `DEPLOYMENT.md`, `SUPERVISORY_OPERATIONS.md` and `FORENSIC_INSPECTION.md` for the NCA-side runbook.

---

## Flow

```
┌─────────────┐      ┌──────────────────┐      ┌─────────────┐
│   Client    │──────│  Attestation API │──────│  Getswish   │
│ CSR         │      │                  │      │     CA      │
│ BankID-sig  │      │ 1. Parse CSR     │      │             │
│ BankID-ocsp │      │ 2. Verify BankID │      │ Issue       │
│ OrgNo       │      │ 3. Verify HSM*   │      │ certificate │
│ SwishNo     │      │                  │      │             │
│ Attestation*│      │                  │      │             │
└─────────────┘      └──────────────────┘      └─────────────┘
                     * For signing certificates only
```

## Certificate types

| Type | Usage | HSM attestation |
|-----|------------|-----------------|
| TRANSPORT | mTLS to Swish API | No |
| SIGNING | Sign payouts | Yes (DORA requirement) |

## API

### POST /api/v1/attestation/verify

**Request:**
`bankIdOcspResponse` is **required** (since 1.4.0) — it supplies the certificate's revocation status at authorisation time and its `producedAt` becomes `bankIdSignatureTime` in the output. The BankID signature must additionally carry the canonical request binding in `usrNonVisibleData`; see "BankID request binding" below. The `certificateType` field is server-enforced: a `SIGNING` request is rejected if it does not carry attestation evidence; a `TRANSPORT` request is rejected if it does.
```json
{
  "csr": "-----BEGIN CERTIFICATE REQUEST-----\nMIIE...",
  "certificateType": "SIGNING",          // Required: SIGNING or TRANSPORT — enforced server-side
  "bankIdSignatureResponse": "PD94bWwgdmVyc2lvbj0iMS4wI...",
  "bankIdOcspResponse": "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",
  "organisationNumber": "5569541234",
  "swishNumber": "1234567890",
  "hsmVendor": "SECUROSYS",                             // Required for SIGNING; ignored for TRANSPORT
  "attestationData": "PD94bWwgdmVyc2lvbj0iMS4wI...",    // Required for SIGNING (not YubiHSM 2)
  "attestationSignature": "eywPlJWUEiLDnaq+NEAs4zB3...", // Required for SIGNING with SECUROSYS
  "attestationCertChain": ["-----BEGIN CERTIFICATE-----\n...", "-----BEGIN CERTIFICATE-----\n..."]
}
```

**Response for signing certificate:**
```json
{
  "valid": true,
  "certificateType": "SIGNING",
  "csrPublicKeyFingerprint": "c2:e7:bc:ce:c8:ae:e1:ed:22:df:6d:69:6d:ba:45:7f:59:55:4b:28:9b:65:08:92:f9:9b:3e:5c:c7:0d:e0:6f",
  "csrPublicKeyAlgorithm": "RSA",
  "attestedPublicKeyFingerprint": "c2:e7:bc:ce:c8:ae:e1:ed:22:df:6d:69:6d:ba:45:7f:59:55:4b:28:9b:65:08:92:f9:9b:3e:5c:c7:0d:e0:6f",
  "hsmVendor": "Securosys",
  "hsmModel": "Primus HSM (RSA 4096)",
  "hsmSerialNumber": "18000000",
  "hsmFirmwareVersion": null,
  "hsmFipsIndicator": null,
  "hsmFipsApprovedMode": null,
  "publicKeyMatch": true,
  "attestationChainValid": true,
  "keyOrigin": "generated",
  "keyExportable": false,
  "bankIdSignatureValid": true,
  "bankIdCertificateChainValid": true,
  "bankIdCertificateCount": 3,
  "bankIdPersonalNumber": "19880807****",
  "bankIdName": "Test Testsson",
  "bankIdUsrVisibleData": "Fullmakt för Swish-certifikat\nOrganisationsnummer 5569541234, Swish-nummer 1234567890\nHögst 4 certifikat",
  "bankIdUsrNonVisibleData": "hsm-mandate:v1;org=5569541234;swish=1234567890;count=4",
  "bankIdRelyingPartyName": "Teknisk leverantör AB",
  "bankIdRelyingPartyOrgNumber": "5569641234",
  "bankIdSignatureTime": "2026-01-15T12:00:00Z",
  "organisationNumber": "5569541234",
  "swishNumber": "1234567890",
  "authorizedSignatory": true,
  "errors": [],
  "warnings": []
}
```

**Response for transport certificate:**
```json
{
  "valid": true,
  "certificateType": "TRANSPORT",
  "csrPublicKeyFingerprint": "c2:e7:bc:ce:c8:ae:e1:ed:22:df:6d:69:6d:ba:45:7f:59:55:4b:28:9b:65:08:92:f9:9b:3e:5c:c7:0d:e0:6f",
  "csrPublicKeyAlgorithm": "RSA",
  "attestedPublicKeyFingerprint": null,
  "hsmVendor": null,
  "hsmModel": null,
  "hsmSerialNumber": null,
  "hsmFirmwareVersion": null,
  "hsmFipsIndicator": null,
  "hsmFipsApprovedMode": null,
  "publicKeyMatch": false,
  "attestationChainValid": false,
  "keyOrigin": null,
  "keyExportable": true,
  "bankIdSignatureValid": true,
  "bankIdCertificateChainValid": true,
  "bankIdCertificateCount": 3,
  "bankIdPersonalNumber": "19880807****",
  "bankIdName": "Test Testsson",
  "bankIdUsrVisibleData": "Fullmakt för Swish-certifikat\nOrganisationsnummer 5569541234, Swish-nummer 1234567890\nHögst 4 certifikat",
  "bankIdUsrNonVisibleData": "hsm-mandate:v1;org=5569541234;swish=1234567890;count=4",
  "bankIdRelyingPartyName": "Teknisk leverantör AB",
  "bankIdRelyingPartyOrgNumber": "5569641234",
  "bankIdSignatureTime": "2026-01-15T12:00:00Z",
  "organisationNumber": "5569541234",
  "swishNumber": "1234567890",
  "authorizedSignatory": true,
  "errors": [],
  "warnings": []
}
```

**Firmware and FIPS state** *(since 1.7.0)*. `hsmFirmwareVersion`, `hsmFipsIndicator` and `hsmFipsApprovedMode` report what a YubiHSM 2 attestation states: the firmware (`1.3.6.1.4.1.41482.4.1`), the FIPS indicator (`.4.10`, an integer) and the FIPS-approved flag (`.4.12`, a boolean), each read from the key attestation certificate or, when it has none, from the next certificate in the chain, the device attestation certificate. They are set only when the chain validated to the pinned Yubico root, whatever `valid` is, and are `null` for every other vendor — hence `null` in the Securosys example above. For the reference YubiHSM 2 (`examples/yubico`) they are `"2.2.0"`, `5` and `null`: its attestation carries no FIPS-approved flag. The indicator is reported, not interpreted, and nothing here maps firmware to a FIPS 140 or Common Criteria certificate. The gatekeeper 1.7.0 receipt carries fields of the same names; hsm does not read them (`HttpGatekeeperClient` ignores unknown properties) and reports its own.

## Four-phase supervisory issuance flow

The reference flow speaks the gatekeeper's two-step supervisory protocol — `verify` followed by `confirm` — wrapped around a local pre-check and the actual certificate issuance. The financial entity's local verifier alone does not constitute auditable evidence under DORA Regulation (EU) 2022/2554 Article 6(10) — it is self-attested. A receipt signed by a structurally separate gatekeeper operated by (or on behalf of) the National Competent Authority — Finansinspektionen for Sweden, exercising powers conferred by EBA Regulation (EU) No 1093/2010 Articles 17 and 29 — is what makes the control falsifiable to the supervisor.

```
CertificateRequest (CSR + attestation + BankID + signatory rights)
      │
      ▼
Phase 1 — Local verification (AttestationService.verifyAndIssue, local pre-check)
      │   Chain → pinned vendor root (PKIX for Securosys / Yubico / Fortanix; explicit signature checks for the others)
      │   CSR public-key match against attested key
      │   BankID XML-DSig + OCSP (with XXE-protected DocumentBuilder)
      │   Signatory rights (pluggable; default is fail-closed)
      │
      ├─ invalid → IssuanceResponse{stage=REJECTED_LOCAL_VERIFICATION}, no gatekeeper call
      │
      ▼
Phase 2 — Gatekeeper.verify (GatekeeperClient.verify, supervisory cross-check)
      │   POST VerifyRequest to NCA gatekeeper /v1/attestation/{countryCode}/verify
      │   Gatekeeper independently re-runs PKIX + attestation checks
      │   Gatekeeper signs the canonical bytes of VerifyResponse with its NCA key
      │   ReceiptVerifier checks signature against GatekeeperKeyRegistry
      │   Receipt's publicKeyFingerprint compared against the CSR's public key
      │   Receipt must be within 5 minutes of now and echo the request's country,
      │   supplier, key purpose and HSM vendor, with key properties of a compliant key
      │   One of the BankID mandate's `count` issuances is used
      │
      ├─ call failed → stage=REJECTED_GATEKEEPER_VERIFY_FAILED (also the gatekeeper's
      │   409 KEY_ALREADY_REGISTERED, since gatekeeper 1.9.0: the key already has a
      │   certificate for this Swish number, and a renewal takes a new key)
      ├─ compliant=false → stage=REJECTED_GATEKEEPER_NOT_COMPLIANT
      ├─ signature invalid → stage=REJECTED_GATEKEEPER_RECEIPT_INVALID
      ├─ receipt approves a different key → stage=REJECTED_RECEIPT_KEY_MISMATCH
      ├─ receipt is not this request's → stage=REJECTED_RECEIPT_MISMATCH
      ├─ mandate's count used up → stage=REJECTED_BANKID_ALREADY_USED (confirm: not issued)
      │
      ▼
Phase 3 — Issuance (IssuanceClient.issue, certificate produced)
      │   Mock implementation: signs leaf with in-process test CA
      │   Production: replace with adapter against Getswish CA
      │   IssuedCertificate carries verifyReceiptId binding it to the VerifyResponse
      │
      ├─ issuance failure → stage=REJECTED_ISSUANCE_FAILED, confirm sent with issued=false
      │   and the reason (ISSUANCE_FAILED when the failure gives none; gatekeeper 1.9.0
      │   refuses a non-issuance without a reason)
      │
      ▼
Phase 4 — Gatekeeper.confirm (GatekeeperClient.confirm, supervisory closure)
      │   POST IssuanceConfirmRequest with the full signing certificate
      │   Gatekeeper validates the certificate against its trusted issuer-CA bundle
      │   Gatekeeper compares public-key fingerprint against the verify-step approval
      │   Confirm response carries loopClosed + publicKeyMatch + registryStatus
      │
      ├─ confirm fails after issuance → stage=ISSUED_BUT_GATEKEEPER_CONFIRM_FAILED
      │   (anomalous state — the certificate exists but the registry could not be
      │    closed; flagged for supervisory review, the certificate must be revoked
      │    by the operator at the issuer, since nothing here revokes it, unless the
      │    failure is shown to be transport-level only; since 1.8.0 the
      │    response names the certificate — serial number, issuer, issuance id —
      │    and does not contain it)
      ├─ confirm answered but does not close the loop (signature not under a
      │   trusted gatekeeper key, foreign verificationId, loopClosed=false, a
      │   registryStatus other than VERIFIED_AND_ISSUED, or the confirmed key
      │   is not the issued certificate's)
      │   → stage=ISSUED_BUT_CONFIRM_NOT_CLOSED (equally anomalous: here the
      │    supervisory record actively contradicts the issuance; the certificate
      │    is not in the response either)
      │
      ▼
IssuanceResponse { stage, issued, verification, verifyReceipt, certificate, confirmResponse, errors }
```

`verifyAndIssue` returns an `IssuanceResponse` containing a `Stage` enum value that identifies precisely the phase at which the flow stopped. The whole `IssuanceResponse` is what the financial entity retains as the audit record for an issuance — it pairs the local verification evidence with the cryptographically signed supervisory authorisation and the supervisory closure.

`POST /api/v1/attestation/verifyAndIssue` is the HTTP endpoint that runs this flow. `POST /api/v1/attestation/verify` runs only Phase 1 and returns the bare `VerificationResponse` (kept for compatibility and for partial-flow inspection).

### Configuration

The gatekeeper and issuance components are pluggable via `application.yaml` / environment variables.

| Property | Reference default | Production value |
| -------- | ----------------- | ---------------- |
| `swish.gatekeeper.mode` | `fail-closed` | `http` |
| `swish.gatekeeper.url` | unset (fail-closed) | NCA gatekeeper base URL, e.g. `https://dora-api.fi.se`; the client appends `/v1/attestation/{countryCode}/verify` and `/confirm`. Must be `https://` |
| `swish.gatekeeper.allow-insecure-http` | `false` | `true` only for a local development run against a gatekeeper without TLS |
| `swish.gatekeeper.ssl-bundle` | empty (JVM defaults) | name of a Spring Boot SSL bundle (`spring.ssl.bundle.*`) holding the trust store for the gatekeeper's certificate and the key store for the FE's mTLS client certificate. A bundle that sets ciphers or enabled protocols stops start-up *(since 1.9.0)*: they are not applied to this connection, and until 1.8.0 they were silently ignored |
| `swish.gatekeeper.signature-algorithm` | `SHA256withRSA` | the JCA algorithm the gatekeeper signs receipts with (its `gatekeeper.signing.algorithm`); one of `SHA256withRSA`, `SHA384withRSA`, `SHA512withRSA`, `SHA256withECDSA`, `SHA384withECDSA`, `SHA512withECDSA`, `Ed25519`, by exact name, and any other value stops start-up (until 1.7.0 only names beginning with SHA1 or MD5 were refused, so `MD2withRSA`, `NONEwithRSA` and the OID of any algorithm were accepted) |
| `swish.gatekeeper.country-code` | `SE` | ISO 3166-1 alpha-2 of the operating NCA; it has to be one of the codes the gatekeeper serves (`gatekeeper.country-codes`, `SE` unless set), or the gatekeeper answers 400 *(gatekeeper 1.9.0)* |
| `swish.gatekeeper.timeout-ms` | `5000` | site policy; the time for one call to the gatekeeper from connecting to the last byte of the answer *(since 1.9.0; until then it ended with the response headers)*. An answer over 1 MiB is refused |
| `swish.gatekeeper.trusted-keys` | empty | newline- or comma-separated PEM certificates of authoritative gatekeeper signing keys, including retired keys still relevant for receipts within the DORA Article 28(6) 5-year retention window. A certificate is trusted by its fingerprint, not by its dates: one that has expired, is not yet valid or has 30 days or less left is reported at WARN at start and trusted as before *(since 1.9.0)* |
| `swish.limits.max-http-request-size` | `1MB` | maximum request body (`RequestSizeLimitFilter`); larger requests are answered 413 when they declare a `Content-Length`; a chunked body is cut off once it passes the cap |
| `swish.limits.rate.capacity` / `.period-seconds` / `.max-tracked-callers` | `60` / `60` / `10000` | requests per caller (`CallerRateLimitFilter`, since 1.9.0): at most `capacity` in `period-seconds`, then 429 with `Retry-After`. The caller is the client certificate of the TLS connection when there is one, otherwise the address the connection comes from; no request header is read for it. `SWISH_RATE_LIMIT_CAPACITY`, `SWISH_RATE_LIMIT_PERIOD_SECONDS`, `SWISH_RATE_LIMIT_MAX_TRACKED_CALLERS`. Until 1.8.0 there was no limit |
| `swish.bankid.max-signature-age` | `PT15M` | ISO-8601 duration; a BankID signature whose OCSP `producedAt` is older is refused with `BANKID_SIGNATURE_TOO_OLD` |
| `swish.bankid.visible-text-template` | empty (the built-in three lines, see "BankID mandate") | the text the signatory is shown and has to have approved, with `<organisationsnummer>`, `<Swish-nummer>` and `<antal>`; since 1.9.0. A template that lacks one of the three stops start-up. `SWISH_BANKID_VISIBLE_TEXT_TEMPLATE` |
| `swish.caller-binding` | `required` (`off` in `application-dev.yaml`) | `required` — the caller's mTLS transport certificate must match the request (`CallerPolicy`): a 123 certificate its Swish and organisation numbers, a 987 certificate the BankID relying party; otherwise `CALLER_NOT_BOUND`, or `CALLER_CERTIFICATE_MISSING` without one. Needs `server.ssl.client-auth=need` with the Swish CA in `server.ssl.trust-store` |
| `swish.bankid.allowed-relying-parties` | empty (every request refused, logged at `WARN`) | comma-separated organisation numbers of the BankID relying parties (the technical suppliers) whose BankID orders may authorise a request; any other is refused with `BANKID_RELYING_PARTY_NOT_ALLOWED` |
| `swish.bankid.require-signing-act` | `true` | the BankID signature must be that of a signing order: `clientInfo/funcId` in the signed data is `Signing` (`BANKID_NOT_A_SIGNING_ACT`) and the signatory's certificate asserts the nonRepudiation key usage (`BANKID_NOT_A_SIGNING_KEY`); `false` accepts the signature of an identification as well, as until 1.7.0 |
| `swish.key-policy.allowed-keys` | `RSA-4096` | comma-separated allow-list of `RSA-<bits>` / `EC-<curve>` (SEC names, e.g. `EC-secp384r1`); any other key is refused with `KEY_POLICY_VIOLATION` |
| `swish.key-policy.require-fips-approved-mode` | `false` | `true` only if every signing key must come from an HSM whose attestation states FIPS-approved mode. Since 1.7.0; `SWISH_KEY_POLICY_REQUIRE_FIPS_APPROVED_MODE`. Only a Yubico attestation can meet it (`FIPS_APPROVED_MODE_NOT_ATTESTED` otherwise); every other vendor is refused with `FIPS_MODE_NOT_IN_ATTESTATION_FORMAT`, and so is the reference YubiHSM 2, which carries no FIPS-approved flag |
| `swish.trust-anchors.<key>` | empty (pinned anchor) | path of a PEM file replacing a pinned trust anchor, obtained from the manufacturer; keys `yubico`, `securosys`, `marvell`, `google-owner`, `thales`, `crypto4a`, `fortanix`, `entrust`. Since 1.7.0; `SWISH_TRUST_ANCHOR_<KEY>` (e.g. `SWISH_TRUST_ANCHOR_GOOGLE_OWNER`). See "Replacing a trust anchor" under Production |
| `swish.key-policy.allowed-csr-signature-algorithms` | `SHA256withRSA,SHA384withRSA,SHA512withRSA` | comma-separated allow-list of JCA names for the CSR's own signature; SHA-1 and MD5 are refused |
| `swish.issuance.mode` | `mock` | replace with custom `IssuanceClient` against the Getswish CA. The built-in test issuer names the customer in the subject as Getswish does, `C=SE, O=<organisation number>, CN=<Swish number>` *(since 1.9.0; `CN=mock-issued, O=hsm, L=test` until 1.8.0)*: gatekeeper 1.9.0 compares the two numbers with the verification and registers no certificate that names another customer |
| `swish.bankid.allow-test-root` | `false` (`true` in `application-dev.yaml`) | `false` — the `Test BankID Root CA v1 Test` anchor is trusted only when this is `true` |
| `swish.issuance.mock.ca-keystore` / `-password` / `ca-alias` | empty | only for local runs: PKCS12 keystore holding the mock issuing CA, so a local gatekeeper can trust it; empty means a fresh CA per start-up |

The three gatekeeper modes are:

- `fail-closed` — default. `FailClosedGatekeeperClient` throws `GatekeeperException` on every call. Production-safe when no gatekeeper URL has been configured: the issuance flow halts at Phase 2 rather than silently issuing certificates without supervisory approval.
- `mock` — `MockGatekeeperClient` runs an in-process gatekeeper using an ephemeral RSA key that is auto-registered with the local `GatekeeperKeyRegistry`. Suitable for demo / CI / peer review but never for production; the receipts are not cryptographically authoritative.
- `http` — `HttpGatekeeperClient` calls a real gatekeeper over HTTPS / mTLS. Receipts are verified against the trust registry populated from `swish.gatekeeper.trusted-keys`.

See `PEER_REVIEW_GUIDE.md` for the full list of reproducible assertions and the test breakdown that exercises each phase.

## Verification logic

The verification pipeline mixes two regulatory regimes that the reader should keep clearly separate:

- **DORA-mandated checks** — HSM attestation (Step 5) and server-enforced certificate type (Step 6). These satisfy DORA Regulation (EU) 2022/2554 Article 6(10) and 9(3)(d), 9(4)(d), 28(1)(a). Failing any of them is a regulatory non-compliance.
- **Integration-side checks** — BankID signature verification (Step 2), OCSP freshness (Step 3) and signatory-rights look-up (Step 4). BankID is the Swedish eID that Getswish AB uses for signatory authentication; technical providers integrating with Swish implement these checks because that is the operational precondition for certificate issuance ("har behörig person godkänt detta?"), not because DORA prescribes it. DORA does not specify how the requesting organisation's signatory is authenticated, and a future change in which eID Swish uses replaces this layer without affecting DORA compliance. eIDAS Regulation (EU) 910/2014 Articles 25 and 29 govern only the *legal effect* of the BankID signature when later presented as evidence; they do not make BankID itself a DORA control.

Numbered pipeline:

1. **CSR**: Parse PKCS#10 via BouncyCastle, **verify the CSR's own signature** under the public key it carries (proof of possession — a failure ends the request with `CSR_SIGNATURE_INVALID`), and extract the public key.
2. **BankID XML-DSig** *(integration-side, not DORA-mandated)*: Parse the BankID signature response with XXE-protected `DocumentBuilder`, verify the enveloping XML-DSig signature against the user certificate's public key (`javax.xml.crypto.dsig.XMLSignatureFactory`, DOM provider), and validate the certificate chain with PKIX `CertPathValidator`. The signature verification is what proves that `usrVisibleData` / `usrNonVisibleData` came from the BankID holder rather than being attacker-grafted onto a legitimate certificate chain. Required because Swish uses BankID for signatory authentication, not by DORA.
   The signed payload must also **bind the signature to this request** — see "BankID request binding" below (`BANKID_NOT_BOUND_TO_REQUEST`).
3. **OCSP (mandatory)** *(integration-side)*: Parse the OCSP response via BouncyCastle's `OCSPResp` / `BasicOCSPResp` / `SingleResp`, verify the response signature, verify the responder certificate under the public key of the CA that issued the user certificate (taken from the PKIX-validated path) and require Extended Key Usage `id-kp-OCSPSigning` (1.3.6.1.5.5.7.3.9) and a current validity period, check `CertStatus` and the nonce binding, confirm that the `CertID` names the user certificate (its serial number, and the issuer name and key hashes of the CA that issued it), and read `producedAt` as the authoritative signing time. **`bankIdOcspResponse` is required** (`@NotBlank`): PKIX validation of the BankID chain runs with revocation checking disabled, so this response is the only evidence of the certificate's status at authorisation time. Over HTTP a request without it fails bean validation with 400 before the service runs; `BANKID_OCSP_REQUIRED` is the error a caller of `AttestationService` directly receives.
4. **Signatory rights** *(integration-side)*: The pluggable `SignatoryRightsVerifier` checks whether the BankID-identified person is authorised to act as a signatory for the requested `organisationNumber` / `swishNumber`. Reference defaults:
   - `swish.signatory-rights.mode=fail-closed` — returns `UNKNOWN` for every query and logs `WARN`; every request fails, SIGNING and TRANSPORT alike.
   - `swish.signatory-rights.mode=mock-registry` — loads `(personalNumber, organisationNumber)` pairs from the JSON file at `swish.signatory-rights.mock-registry.path` (default `classpath:signatory-rights.json`, which this repository does not ship, so without the property every query is UNAUTHORISED) to demonstrate the integration shape; not authoritative.
   Production deployments must replace this with a Bolagsverket- or Swish-agreement-registry-backed implementation.
5. **HSM attestation** *(DORA-mandated; SIGNING only)*:
   - Verify that the public key in the CSR matches the attested key (comparison via `MessageDigest.isEqual`; until 1.7.0 the Thales, Fortanix and nShield verifiers used `Arrays.equals`, which this line did not say. The values compared are public).
   - Verify the attestation certificate chain with PKIX `CertPathValidator` anchored at the pinned vendor root CA.
   - Verify the attestation signature. Securosys: a detached `SHA256withRSA` (PKCS#1 v1.5) signature over the raw XML bytes, which is what the real fixture carries. PSS-signed attestations (`CKM_SHA256_RSA_PKCS_PSS`, the mechanism in Securosys' own PKCS#11 example `hsm-api-examples/pkcs/c/src/attestation.cpp`) are not supported and are rejected. Cloud HSMs: see the vendor table below.
   - Verify key attributes: generated on the device and not exportable. Securosys: the root element must be `<private_key creation="generated">` (`SECUROSYS_KEY_NOT_GENERATED` otherwise) and `extractable=false`, `never_extractable=true`, `sensitive=true`, `always_sensitive=true`. Yubico: the origin and capabilities extensions.
   - With `swish.key-policy.require-fips-approved-mode=true` *(since 1.7.0)*: require an attested FIPS-approved flag of `true` (Yubico only, from a validated chain). The refusal is local, so the request never reaches the gatekeeper; TRANSPORT requests are not affected.
6. **Server-enforced certificate type** *(DORA-mandated)*: SIGNING requests that do not carry attestation evidence are rejected. TRANSPORT requests that do carry attestation data are rejected as ambiguous.
7. **Issue certificate**: The Swish CA issues a transport or signing certificate matching the validated request type.

### BankID mandate

A BankID signature proves that a person signed *something*. To make it prove that they authorised certificates for *this* organisation and Swish number, the relying party (the technical supplier) puts a mandate string in `usrNonVisibleData` when creating the BankID sign order. BankID returns it inside the signed `bankIdSignedData` element, so it is covered by the XML-DSig Reference and cannot be substituted after signing.

The string, exactly (single line, no padding, no trailing separator):

```
hsm-mandate:v1;org=<organisationNumber>;swish=<swishNumber>;count=<1..99>
```

- `<organisationNumber>` (10 or 12 digits) and `<swishNumber>` (10 digits) must equal the values sent in each request, verbatim.
- `<count>` is the number of certificates the signatory authorises. The visible text states the same number (`BankIdConsentPolicy`, below).
- The string is UTF-8 encoded and base64 encoded once, into the BankID sign order's `userNonVisibleData` parameter. It comes back base64-encoded in the `usrNonVisibleData` element of the signature XML; `BankIdService` decodes that layer and reads the mandate. Anything other than exactly this format is no mandate (`BANKID_NOT_BOUND_TO_REQUEST`).

The signature is collected once, and the technical supplier then makes one call per certificate, creating each CSR just before its call. A CSR therefore cannot be named in the mandate, and one signature serves up to `count` requests with different CSRs. 1.4.0–1.5.0 bound each signature to one CSR (`hsm-csr:v1;org=…;swish=…;csr-sha256=…`), which allowed one key per signature, contrary to a mandate for several certificates, but did not limit how often that key was issued; that format is no longer accepted. What bounds a signature now: the count, the age limit below, the allowed relying parties and the caller's transport certificate (`CallerPolicy`), so only the company itself or the technical supplier that collected the signature can use it.

A BankID signature is accepted only while it is fresh: the OCSP response's `producedAt` (the signing time) must be at most `swish.bankid.max-signature-age` old (default 15 minutes) and, like the entry's `thisUpdate`, no more than 5 minutes in the future. BankID's OCSP responses carry no `nextUpdate` (the production example above has none), so this is the only age limit. A signature whose OCSP response was produced before the service started is refused as well (`BANKID_SIGNATURE_BEFORE_START`, since 1.9.0): the record of used signatures is empty at start, and until 1.8.0 a restart made every signature of the last 15 minutes usable again for its whole count. After a restart the signatory signs anew. A signature authorises `count` issuances: `verifyAndIssue` uses one just before issuing, and an issuance beyond the count is refused with `REJECTED_BANKID_ALREADY_USED`. The record of used signatures is held in memory for as long as the signature is fresh; several instances behind a load balancer need a shared store to refuse a replay across them.

The mandate sits in data the signatory never sees, so further checks apply (`BankIdConsentPolicy`). The BankID relying party, whose organisation number is in `srvInfo` inside the signed data, must be listed in `swish.bankid.allowed-relying-parties` (`BANKID_RELYING_PARTY_NOT_ALLOWED`). And `usrVisibleData`, the text the signatory approved, must be the mandate text for the request and nothing else (`BANKID_VISIBLE_TEXT_MISMATCH`). The text is `swish.bankid.visible-text-template` with the request's organisation number at `<organisationsnummer>`, its Swish number at `<Swish-nummer>` and the mandate's count at `<antal>`; unless set, three lines:

```
Fullmakt för Swish-certifikat
Organisationsnummer <organisationsnummer>, Swish-nummer <Swish-nummer>
Högst <antal> certifikat
```

The relying party sends exactly this as the BankID sign order's `userVisibleData` (UTF-8, base64, line breaks as LF or CR LF). The organisation number may be written with a hyphen before its last four digits, and a 12-digit number that starts with 16 as its ten digits; every other character has to match, and a template that lacks one of the three placeholders stops the start. *(Changed in 1.9.0. Until 1.8.0 the text only had to contain the organisation number, the Swish number and the count in parentheses somewhere, with the wording free: the party that started the order could put the three values into a text about something else, an approval of a log-in for instance, and the signature was a mandate.)* Since 1.8.0 the signature must also be that of a signing order and not of an identification, which can show the holder a text as well: `clientInfo/funcId` inside the signed data must be `Signing` (`BANKID_NOT_A_SIGNING_ACT`) and the signatory's certificate must assert the nonRepudiation key usage (`BANKID_NOT_A_SIGNING_KEY`); `swish.bankid.require-signing-act=false` switches both off. The value `Signing` and the key usage are those of the signature format as FriBID documents it (https://fribid.se/dev-docs/signature-format.html). BankID hands out its own specification of the signature on request, and the check has not been run against a production signature (`CROSS_REFERENCE.md`, GAP list). A missing `usrNonVisibleData`, or a mandate for a different organisation number or Swish number, is rejected with `BANKID_NOT_BOUND_TO_REQUEST`.

Who calls is checked as well (`CallerPolicy`). The API is called with mTLS, with the company's transport certificate (Swish number 123…) or the technical supplier's (987…). Both carry the number in CN and the organisation number in O, as in the requests in `examples/` (`C=SE, O=5569743098, CN=1231015932`). A 123 certificate may only request certificates for its own Swish number and organisation number; a 987 certificate only for requests whose BankID order it started as relying party. Any other certificate, or none, is refused (`CALLER_NOT_BOUND`, `CALLER_CERTIFICATE_MISSING`). The chain and validity of the certificate are checked by the TLS layer (`server.ssl.client-auth=need`, the Swish CA in the trust store); `CallerPolicy` reads the identity the handshake established.

Steps 2–4 reflect Swish's current operational integration (BankID for signatory authentication; signatory-rights look-up against an out-of-band registry); if Swish ever switches eID provider, only steps 2–4 change. Steps 5–6 are fixed by DORA and cannot be substituted regardless of any integration-side change.

## Supported HSM vendors

**Inclusion criterion.** A vendor is supported when a third party can verify offline, against a published vendor root and without a human witness or the involvement of the vendor or the financial entity, that an individual key was generated in the HSM and cannot be exported from it. The criterion follows from DORA (Regulation (EU) 2022/2554) Article 9(3)(d), under which ICT solutions and processes shall "ensure that data is protected from risks arising from data management, including poor administration, processing-related risks and human error" (Swedish text: "säkerställa att uppgifterna skyddas mot risker som uppstår från datahanteringen, inbegripet bristfällig förvaltning, processrelaterade risker och den mänskliga faktorn"), and from Article 9(4)(d), under which financial entities shall "implement policies and protocols for strong authentication mechanisms, based on relevant standards and dedicated control systems, and protection measures of cryptographic keys whereby data is encrypted based on results of approved data classification and ICT risk assessment processes". The same question is put to every vendor: can the requirement be shown to be met with the vendor's attestation? A vendor marked ❌ is one for which it cannot be shown; that is not a finding that the vendor, or an entity using it, fails DORA.

| Vendor | Status | Request format |
|--------|--------|----------------|
| Crypto4A QASM | ✅ | `attestationData` (the QASM attestation message, base64 of DER or the PEM `ATTESTATION MESSAGE` block). Every signature block (ECDSA P-384 and HSS) must verify over the claims and chain to the pinned C4A_RCA key; the key's `key-spki` must be the CSR key and the same object must carry private-key class, `key-is-confined`, `key-is-hardware-generated` and `key-never-extracted`, plus `qasm-certified-production` and `attestation-keys-are-unique`. Verified against the PKI Consortium's published message (`src/test/resources/vendor-fixtures/crypto4a`). |
| Entrust nShield | ✅ | `attestationData` (the key attestation bundle JSON from `nfkmattest`). Warrant from the pinned KWARN-1 key to the module's KLF2 and ESN; module state signed by KLF2; security officer's key and module key bound by the world binding certificate; key generation certificate signed by the module's KML, for the CSR key; the generation-time ACL must not make the key recoverable (no security-officer-certified group, no recovery blob) nor allow export or key-wrapping permissions, and working blobs must be under the module key. Only `ModuleInformation` warrants are accepted. Entrust's two example bundles (`src/test/resources/vendor-fixtures/nshield`) carry `FieldUpgradeModuleInformation` warrants and are refused; below the warrant (reissued under a test root with their real KLF2 and ESN) the softcard-protected key verifies and the recoverable one is refused. |
| Fortanix DSM | ✅ | `attestationData` (the key attestation JSON from DSM, `key_attestation_<key UUID>.json`). Authority certificate by PKIX with Fortanix's attestation policy under the pinned Fortanix root at the statement's signing time; the statement must be signed by it, attest the CSR key and carry `fortanixKeyGeneratedInDSM` and `fortanixKeyNeverExportable`. Since 1.8.0 the authority certificate must also state `fortanixFX2200` (`1.3.6.1.4.1.49690.2.5.1.1`) as the minimum protection profile of the cluster's nodes in `fortanixClusterNodeEnrollmentPolicy` (`1.3.6.1.4.1.49690.2.5`), the attestation's statement about what the cluster's nodes run on; without it the request is refused with `FORTANIX_CLUSTER_PROFILE_NOT_STATED`. Verified against the sample in Fortanix's documentation (`src/test/resources/vendor-fixtures/fortanix`). |
| Securosys Primus | ✅ | `attestationData` (XML), `attestationSignature`, `attestationCertChain`. Verified against the reference Primus HSM's attestation of an RSA-4096 key (`examples/securosys`, `RealAttestationFixtureTest`). |
| Thales Luna | ✅ | `attestationData` (base64 of the DER Public Key Confirmation from `cmu getpkc`). PKC chain (Proof of Origin, Device Authentication, Hardware Origin, Mfg Integrity) under the pinned Chrysalis-ITS Root key; the Proof of Origin certificate's key must be the CSR key. Verified against Thales's own test vector (`src/test/resources/vendor-fixtures/thales-luna`). |
| Yubico YubiHSM 2 | ✅ | `attestationCertChain`. Verified against the reference YubiHSM 2's attestation of an RSA-4096 key (`examples/yubico`, `RealAttestationFixtureTest`). |
| Azure Managed HSM | ⚠️ | `attestationData`: the JSON from `az keyvault key get-attestation` (whole, or its `attributes` or `attributes.attestation` object). Marvell chain under the pinned Marvell roots, both attestations signed by the partition certificate, key attributes and RSA modulus read from the signed blobs (`MarvellAttestation`). Never valid until a real attestation confirms the format (`MARVELL_FORMAT_UNCONFIRMED`). |
| Google Cloud HSM | ⚠️ | `attestationData` (base64 of `attestation.dat`, gzip or decompressed), `attestationCertChain`. Marvell chain and Google owner chain (Hawksbill Root v1 prod), both pinned; key attributes and RSA modulus read from the signed blob. Never valid until a real attestation confirms the format (`MARVELL_FORMAT_UNCONFIRMED`). |
| Marvell LiquidSecurity | ⚠️ | `attestationData` (base64 of `attest.dat`, produced when the key is generated), `attestationCertChain` (partition and card certificates). Marvell chain under the pinned Marvell roots, key attributes and RSA modulus or EKCV read from the signed blob. Never valid until a real attestation confirms the format (`MARVELL_FORMAT_UNCONFIRMED`). |
| AWS CloudHSM | ❌ | Excluded: the requirement in Article 9(3)(d) cannot be shown to be met for an individual key. AWS CloudHSM attests the identity of the HSM and the cluster, and only until the cluster is initialised (AWS CloudHSM User Guide, page `verify-hsm-identity`). That attestation does not cover individual keys, so it cannot be independently verified that a key was generated in the HSM and cannot be exported. |


### Yubico YubiHSM 2

A YubiHSM 2 attestation chain has **three** certificates that together reach the pinned Yubico root CA:

1. **Per-key attestation cert** (the leaf) — produced when the client requests attestation for a specific key. Subject example: `CN=YubiHSM Attestation id:0x0024`. Issued by the device's own factory attestation CA.
2. **Per-device factory attestation cert** — pre-loaded as opaque object ID 0 on every YubiHSM 2. Subject example: `CN=YubiHSM Attestation (20783176)` where the number is the device serial. Issued by a Yubico Sub-CA.
3. **Sub-CA cert** — the intermediate. Subject example: `CN=Yubico YubiHSM 6742036 Sub-CA`. Issued by the pinned Yubico root.

The verifier pins only the root; the client must bundle all three lower certs in `attestationCertChain`. PKIX builds the chain leaf → factory CA → Sub-CA → pinned root and rejects on any break.

```bash
# 1. Request attestation for a specific key in the HSM. This produces the
#    per-key attestation certificate (the leaf). Exact command depends on
#    your YubiHSM tooling; below is the yubihsm-shell form.
yubihsm-shell -a sign-attestation-certificate \
              --attestation-id <key-id> --outformat PEM > attestation.pem

# 2. Fetch the per-device factory attestation certificate (opaque object ID 0).
yubihsm-shell -a get-opaque -i 0 --outformat PEM > device-ca.pem

# 3. Read the Authority Key Identifier of device-ca.pem to identify which
#    Yubico Sub-CA signed it. Yubico publishes one PEM per Sub-CA SKI.
openssl x509 -in device-ca.pem -noout -text | grep -A1 "Authority Key Identifier"
# → e.g. keyid:E4:5D:A5:F3:61:B0:91:B3:0D:8F:2C:6F:A0:40:DB:6F:EF:57:91:8E

# 4. Download the matching Sub-CA from Yubico (filename = SKI without colons).
curl -O https://developers.yubico.com/YubiHSM2/Concepts/E45DA5F361B091B30D8F2C6FA040DB6FEF57918E.pem
```

Request:
```json
{
  "hsmVendor": "YUBICO",
  "attestationCertChain": [
    "<content from attestation.pem>",
    "<content from device-ca.pem>",
    "<content from E45DA5F361B091B30D8F2C6FA040DB6FEF57918E.pem>"
  ],
  ...
}
```

Since 1.7.0 the verifier also reports the firmware, FIPS indicator and FIPS-approved flag of the attestation (see "Firmware and FIPS state" above); they never change `valid`, except through the optional `swish.key-policy.require-fips-approved-mode`.

The Yubico root CA is *not* sent in the request — it is pinned in `YubicoVerifier` (SHA-256 `09:4A:3A:C4:93:C2:BD:CD:65:A5:4B:DF:40:19:0F:52:BB:03:F7:15:63:97:A3:FC:69:D8:AA:9A:39:2F:B7:24`). A complete real-world example payload is bundled at `examples/yubico/request.json`; the integration test in `RealAttestationFixtureTest` exercises that fixture.

## Azure Managed HSM

The client must:
```bash
az keyvault key get-attestation --hsm-name contoso --name mykey --file attestation.json
```

Request:
```json
{
  "hsmVendor": "AZURE",
  "attestationData": "<content from attestation.json>",
  ...
}
```

### Google Cloud HSM

The client must:
```bash
# 1. Download attestation and certificate chain
gcloud kms keys versions describe 1 \
  --key mykey --keyring myring --location global \
  --attestation-file attestation.dat.gz

gcloud kms keys versions get-certificate-chain 1 \
  --key mykey --keyring myring --location global \
  --output-file certs.pem

# 2. Base64 encode for API calls (gzip or decompressed are both accepted)
base64 -w0 attestation.dat.gz > attestation.b64
```

Request:
```json
{
  "hsmVendor": "GOOGLE",
  "attestationData": "<content from attestation.b64>",
  "attestationCertChain": ["<content from certs.pem>"],
  ...
}
```

### Marvell LiquidSecurity

A physical Marvell LiquidSecurity HSM, the hardware behind Azure Managed HSM
and Google Cloud HSM, signs a key attestation when the key is generated
(Marvell: "When you create a key on a Marvell HSM, you can optionally request
an attestation statement"). A financial entity that wants to show DORA
Art. 9.3 d met requests it at generation and keeps `attest.dat` with the
partition and card certificates.

Request:
```json
{
  "hsmVendor": "MARVELL",
  "attestationData": "<base64 of attest.dat>",
  "attestationCertChain": ["<partition certificate PEM>", "<card certificate PEM>"],
  ...
}
```

### Thales Luna

A Luna HSM issues a Public Key Confirmation (PKC) for one of its key pairs
with `cmu getpkc`. Thales: "A Luna HSM will issue confirmations only for
private keys that were created by a Luna cryptographic module and that can
never exist outside the security perimeter of a Luna HSM", and `cmu getpkc`
"works with non-extractable keys only". The PKC has no attribute list; that
the HSM issued it is the evidence.

Request:
```json
{
  "hsmVendor": "THALES",
  "attestationData": "<base64 of the DER PKC (.p7b)>",
  ...
}
```

### Crypto4A QASM

The QASM signs a set of claims about a key, each checked by the HSM before
signing (Crypto4A, "Attestation using the QASM", C4A-302-0043). The
verifier requires the CA/Browser Forum template's claims plus three that
template leaves optional: `key-is-confined` (.2.7, "generated on the
claiming QASM and can not be transferred in any way out of the QASM"),
`key-is-hardware-generated` (.2.8) and `key-never-extracted` (.2.9).
Generate it with, for example,
`spa-key-man attest claim --private-key-is-on-hsm <private-key-uuid> --out message.pem`.

Request:
```json
{
  "hsmVendor": "CRYPTO4A",
  "attestationData": "<message.pem, or base64 of its DER>",
  ...
}
```

### Fortanix DSM

Fortanix DSM SaaS issues a key attestation statement, an X.509 structure
signed by the cluster's Key Attestation Authority, with claims about the
key: `fortanixKeyGeneratedInDSM` and `fortanixKeyNeverExportable` ("never
exported from Fortanix DSM and may not be exported in the future. This
prohibition also includes export in encrypted form"). Download it in the
DSM UI (security object → DOWNLOAD CERTIFICATE) or with
`POST /crypto/v1/keys/key_attestation`.

Request:
```json
{
  "hsmVendor": "FORTANIX",
  "attestationData": "<key_attestation_<key UUID>.json>",
  ...
}
```

### Entrust nShield

An nShield key attestation bundle (`nfkmattest`) carries the module's
warrant, issued by Entrust under KWARN-1, the module state certificate, the
security world's binding certificates and the key generation certificate,
which records the key's generation-time ACL. The ACL decides whether the
key is recoverable: a permission group certified by the security officer's
key ("trump ops") or a MakeArchiveBlob action lets the Administrator Card
Set holders load and use the key without its own protection, so such a key
is refused (`NSHIELD_KEY_RECOVERABLE`). Only `ModuleInformation` warrants
are accepted. Entrust states that `FieldUpgradeModuleInformation`
certificates "depend on signatures made using legacy DSA-1024 keys,
limiting their security", and NIST SP 800-131A no longer allows signatures
to be made with DSA-1024; such a warrant is refused after its signatures
have verified under KWARN-1. Key hashes are computed for RSA, DSA and ECDSA
P-256 keys; other keys are refused.

Request:
```json
{
  "hsmVendor": "ENTRUST",
  "attestationData": "<the bundle JSON>",
  ...
}
```

## Prerequisites

```bash
brew install openjdk@21
sudo ln -sfn $(brew --prefix openjdk@21)/libexec/openjdk.jdk /Library/Java/JavaVirtualMachines/openjdk-21.jdk
export JAVA_HOME=/Library/Java/JavaVirtualMachines/openjdk-21.jdk/Contents/Home
java -version
```

```bash
mvn dependency:resolve
```

## Build and run

Install extensions in VSCode or setup your dev environment for Java and Spring Boot:

```bash
vscjava.vscode-java-pack
vmware.vscode-boot-dev-pack
```

```bash
mvn clean package
java -jar target/hsm-1.9.0.jar
```

**Swagger UI** is off in every profile except `dev` (`application-dev.yaml`); the
OpenAPI document and the UI have no run-time function and are kept out of the
deployed surface. Until 1.7.0 that was not so for the UI's files: Spring Boot
served the swagger-ui WebJar under `/webjars/swagger-ui/**` in every profile,
and in `dev` `/swagger-ui.html` redirected to a 404 because springdoc looked for
another version of the WebJar than the one `pom.xml` pins. Since 1.8.0 static
resources are not mapped (`spring.web.resources.add-mappings=false`) and
`application-dev.yaml` names the pinned version. Locally:

```bash
java -jar target/hsm-1.9.0.jar --spring.profiles.active=dev
# http://localhost:8080/swagger-ui.html   http://localhost:8080/v3/api-docs
```

## Production

Production deployment requires, beyond the reference configuration shipped here:

- **HSM manufacturer root CAs**:
  - **Securosys Primus** (`SecurosysVerifier`) — real vendor-issued root. *(Since 1.7.0)* its comment block names Securosys's source, `https://support.securosys.com/external/knowledge-base/article/147` (file `hsm_rsa_root.crt`), linked from `https://docs.securosys.com/primus-hsm/tutorials/key_attestation_verify`, which warns: "Always download the root certificate directly from Securosys. Do not accept it from an auditee."
  - **Yubico YubiHSM** (`YubicoVerifier`) — real vendor-issued root, sourced from `https://developers.yubico.com/YubiHSM2/Concepts/yubihsm2-attest-ca-crt.pem`. SHA-256 fingerprint `09:4A:3A:C4:93:C2:BD:CD:65:A5:4B:DF:40:19:0F:52:BB:03:F7:15:63:97:A3:FC:69:D8:AA:9A:39:2F:B7:24`. Operators should re-verify the fingerprint against an authoritative Yubico source.
  - **Azure Managed HSM** (`AzureHsmVerifier`) and **Google Cloud HSM** (`GoogleCloudHsmVerifier`) share `MarvellAttestation`, which pins the two Marvell roots in Microsoft's validator (MIT, `Azure/azure-managed-hsm-key-attestation`): the LiquidSecurity root reissued 2024-07-25 to 2034-07-23 with the same key as the 2015 root pinned before (SHA-256 `23:01:43:DF:00:E0:B4:52:74:3E:06:8A:5B:3F:C0:8D:F8:F0:6C:EF:C4:85:4E:A6:27:AE:B7:EB:D7:0E:E2:F4`) and the LiquidSecurity 2 root (SHA-256 `17:64:4D:E0:D3:3B:C7:3B:2F:4E:F4:C2:0A:11:F6:C8:CC:1F:72:3A:4C:D8:3E:E6:00:36:1C:BB:24:D8:D2:E5`). Google's owner root "Hawksbill Root v1 prod" (SHA-256 `46:B5:FD:35:1D:56:A0:72:1C:A0:AF:CD:17:31:C0:F7:B7:4E:39:41:EB:81:8B:FD:0E:C3:6E:29:DF:0D:E0:95`, valid to 2030-01-01) is copied from Google's `verify_attestation_chains.py`. Microsoft's validator also checks a partition chain, but it starts from a self-signed certificate taken from the submitted bundle, so it is not used. *(Since 1.7.0)* the comment blocks name the manufacturers' files: `https://www.marvell.com/content/dam/marvell/en/public-collateral/security-solutions/liquid_security_certificate.zip` for the Marvell roots (compared on 2026-10-31: it holds another certificate for the first root's key, and not the LS2 root, which Marvell shows on its LiquidSecurity 2 certificate page: https://www.marvell.com/products/security-solutions/nitrox-hs-adapters/liquidsecurity2-certificate-ls2-g-axxx-mi-f-bo.html) and `https://www.gstatic.com/cloudhsm/roots/global_1498867200.pem` for Google's owner root. Operators should re-verify the roots against them.
  - **Thales Luna** (Chrysalis-ITS Root key), **Crypto4A** (C4A_RCA key), **Fortanix** (Attestation and Provisioning Root CA) and **Entrust nShield** (KWARN-1 key) — see the table below.
  - All pinned trust anchors — placeholder or real — are loaded fail-closed: if any cannot be parsed, the Spring Boot application refuses to start.
  - *(Since 1.7.0)* every anchor has a "Pinned trust anchor" comment block beside its constant, and `TrustAnchorPinningTest` (8 tests, the same in gatekeeper) asserts its subject, SHA-256 and validity, that each certificate is self-issued and its self-signature verifies, the key hashes, and that the verifier built by its no-argument constructor holds exactly this anchor, so changing a constant fails the build. SHA-256 is of the DER certificate unless stated:

    | Anchor (constant) | Pinned as | SHA-256 | Validity (UTC) |
    | --- | --- | --- | --- |
    | Yubico YubiHSM Root CA (`YubicoVerifier.YUBICO_ROOT_CA`) | PKIX trust anchor | `09:4A:3A:C4:93:C2:BD:CD:65:A5:4B:DF:40:19:0F:52:BB:03:F7:15:63:97:A3:FC:69:D8:AA:9A:39:2F:B7:24` | 2017-01-01 – 2071-10-05 |
    | Securosys `CN=PRIMUS_HSM_ROOTKEY` (`SecurosysVerifier.SECUROSYS_ROOT_CA`) | PKIX trust anchor | `D2:C9:3D:8F:69:BC:8D:62:4E:37:F2:5B:9E:6E:7B:EC:41:76:1A:AB:86:4C:94:F3:79:36:1B:9B:78:A9:DB:97` | 2024-08-21 – 2054-08-14 |
    | Marvell LiquidSecurity root (`MarvellAttestation.MARVELL_ROOT_PEM`) | issuer of the card certificate (Azure, Google, Marvell) | `23:01:43:DF:00:E0:B4:52:74:3E:06:8A:5B:3F:C0:8D:F8:F0:6C:EF:C4:85:4E:A6:27:AE:B7:EB:D7:0E:E2:F4` | 2024-07-25 – 2034-07-23 |
    | Marvell LiquidSecurity 2 root (`MarvellAttestation.MARVELL_LS2_ROOT_PEM`) | as above | `17:64:4D:E0:D3:3B:C7:3B:2F:4E:F4:C2:0A:11:F6:C8:CC:1F:72:3A:4C:D8:3E:E6:00:36:1C:BB:24:D8:D2:E5` | 2024-07-22 – 2034-07-20 |
    | Google Hawksbill Root v1 prod (`GoogleCloudHsmVerifier.HAWKSBILL_ROOT_PEM`) | issuer of the owner card and partition certificates | `46:B5:FD:35:1D:56:A0:72:1C:A0:AF:CD:17:31:C0:F7:B7:4E:39:41:EB:81:8B:FD:0E:C3:6E:29:DF:0D:E0:95` | 2017-07-01 – 2030-01-01 |
    | Thales Chrysalis-ITS Root, serial 80450000000D (`ThalesLunaVerifier.CHRYSALIS_ROOT_PEM`) | public key | certificate `69:6A:7E:E6:7B:C4:FA:CF:F6:09:11:BC:0B:24:A3:A6:BC:E7:5A:2E:F4:C4:23:18:44:8A:DD:45:01:B6:99:69`; key `5D:31:FC:46:2A:E8:A1:A5:32:7B:14:9F:F4:3A:A6:D8:67:A2:8D:7E:17:CA:1C:CA:7E:7D:51:4C:F8:CD:C1:32` | 2002-01-01 – 2032-01-01 |
    | Crypto4A C4A_RCA (`Crypto4AVerifier.C4A_ROOT_PEM`) | public key | certificate `63:7E:6A:7E:95:DE:D7:27:2F:5B:3E:5A:0D:94:41:4D:23:E1:B5:4F:9E:2E:65:93:B6:41:75:62:BB:B5:43:3C`; key `40:14:6C:BF:79:12:E0:A2:9C:A6:01:F9:A1:63:5E:37:BA:8D:69:A4:CD:B8:8A:9A:F1:63:16:33:E7:34:9B:F0` | 2020-07-13 – 2045-07-13 |
    | Fortanix Attestation and Provisioning Root CA (`FortanixVerifier.FORTANIX_ROOT_PEM`) | PKIX trust anchor | certificate `D7:1A:15:B3:4E:78:1E:9E:F9:13:54:FA:BA:E8:B1:15:E0:62:B8:97:95:FE:C3:AE:C0:E0:45:FE:D2:66:C2:C2`; key `D0:12:75:CC:16:BD:C2:DA:D8:CD:51:53:2B:CF:C9:E6:9E:DB:99:63:A4:32:4A:A5:E1:29:45:37:2A:FB:5E:15` | 2023-09-01 – 2033-08-29 |
    | Entrust nShield KWARN-1, ECDSA P-521 (`NShieldVerifier.KWARN_1_X`, `KWARN_1_Y`) | bare public key | DER SubjectPublicKeyInfo built from X and Y: `DF:8F:05:A3:95:96:BB:9C:4A:8C:C4:D3:B6:DE:10:60:7F:36:2D:71:82:E8:81:EA:82:A5:ED:C7:CD:CD:F8:4F` | none |

    The full subject DNs and validity instants are in the comment blocks and in gatekeeper's `README.md` ("Pinned trust anchors"). Compare each value with what the manufacturer publishes before relying on it. *(Since 1.7.0)* the comment blocks also name the manufacturers' sources for the other four: Thales `https://thalesdocs.com/gphsm/luna/10.2/docs/network/Content/admin_partition/confirm/safenet-root.pem` (the root `cmu verifyhsm` uses; compared on 2026-10-31: another certificate, serial 804500000007, for the pinned key, so compare the key SHA-256), Fortanix `https://pki.fortanix.com/Fortanix_Attestation_and_Provisioning_Root_CA.crt` (the constant is byte-identical to the root in Fortanix's published sample statement), Entrust `https://nshielddocs.entrust.com/app-notes/warrants/root-key.html` (the first and last 16 hex digits of X and Y against the page; the whole key by Entrust's example warrants, which verify under it), and for Crypto4A `https://support.crypto4a.com/cs/Certificate`, and the PKI Consortium's `validation/crypto4a-qasm.md` (https://github.com/pkic/remote-key-attestation/blob/main/validation/crypto4a-qasm.md), which Crypto4A contributed itself (pull request #21, 2024). **Every anchor is confirmed against the manufacturer's own material:** Yubico's and Securosys's by the real attestations from the reference hardware, which validate under them; Google's and Fortanix's by being byte-identical to the root in the manufacturer's published sample; Entrust's by Entrust's example warrants, which verify under KWARN-1; Thales's by its published `safenet-root.pem`, another certificate for the same key; the first Marvell root by Marvell's `liquid_security_certificate.zip`, which holds another certificate (serial C0EAADF434DEDC17, expired 2025-11-16) for the same key; the Marvell LS2 root by Marvell's LiquidSecurity 2 certificate page (`liquidsecurity2-certificate-ls2-g-axxx-mi-f-bo.html`), which shows another certificate (2022-01-07 to 2032-01-05) with the same RSA modulus; Crypto4A's by being byte-identical to C4A_RCA on Crypto4A's support site (`https://support.crypto4a.com/cs/Certificate`) and in the file Crypto4A contributed to the PKI Consortium's repository (pull request #21).
  - **Replacing a trust anchor** *(since 1.7.0)*. `swish.trust-anchors.<key>` names a PEM file that replaces the pinned anchor in the verifiers using it; blank, the default, keeps the pinned anchor and verification as before (`TrustAnchorsTest`, `TrustAnchorDefaultWiringTest`). `yubico`, `securosys`, `google-owner`, `thales` and `fortanix` take one self-signed RSA certificate, `crypto4a` one self-signed EC P-384 certificate (for Thales and Crypto4A the verifier uses its key), `marvell` one or more self-signed RSA certificates, which replace both Marvell roots for the Azure, Google and Marvell verifiers together, and `entrust` one PEM `PUBLIC KEY` on P-521 (named curve, uncompressed point). Anything else — a missing file or one over 1 MiB, DER instead of PEM (convert with `openssl x509 -inform DER -in root.crt -out root.pem`), the wrong block type or count, key type or curve, a certificate that is not self-issued and self-signed, a duplicate, an unknown key such as `yubikey` or a key named twice — stops start-up with an `IllegalStateException` naming the property and the path. Start-up logs each override at INFO with its path and SHA-256 (for certificates also subject and validity), and a WARN with the override's and the pinned SHA-256 (for certificates also whether the key is the same) when it is not the pinned anchor. hsm has no endpoint that reports the anchors in use; that log is the record. Not checked: validity (only logged), BasicConstraints, key usage, key size; the Thales, Crypto4A and Fortanix key-hash checks apply only to the pinned constants. Set the keys by environment variable, command-line argument, system property or external configuration file; `SpringApplication.setDefaultProperties` does not work, because the packaged `application.yaml` declares them. Environment variables have not been tested. **Tested only with test roots and with the pinned anchors written to files.**
- **Signatory-rights registry**: replace the default `FailClosedSignatoryRightsVerifier` with a production `SignatoryRightsVerifier` adapter wired to an authoritative source (Swish agreement registry / Bolagsverket). Configure via `swish.signatory-rights.mode=<your-adapter>`. The fail-closed default will reject every request, SIGNING and TRANSPORT alike, until this is done.
- **Marvell attestation format**: `MarvellAttestation` follows Marvell's "LiquidSecurity HSM - Software Key Attestation" page (response layout with key-1/key-2 offsets, attribute numbers including `OBJ_ATTR_MODULUS` `0x0120`, KCV `0x0173` and EKCV `0x1003`, and a parsed RSA key-pair example), Marvell's MIT-licensed `verify_pubkey.py`, Microsoft's MIT-licensed parser and validator (byte offsets, firmware 2.x/3.x signatures) and Google's sample (gzip, SHA-256 PKCS#1 v1.5, owner chain). Neither cloud vendor's tool binds the attestation to a public key; here the private key must match the CSR key through its modulus or EKCV (SHA-256 of the DER public key, as `verify_pubkey.py` computes it and Marvell's example confirms), directly or through the public-key object in the same signed blob. Until a real Azure or Google attestation is committed as a fixture and `MarvellAttestation.FORMAT_CONFIRMED_BY_REAL_SAMPLE` is set, both verifiers add `MARVELL_FORMAT_UNCONFIRMED` and never report a valid attestation.
- **BankID XML-DSig integration test vectors**: the test suite builds its own PKI in-memory with BouncyCastle (see `src/test/java/.../testsupport/TestPki.java`) and asserts fail-closed behaviour. Before production, extend the suite with real BankID test vectors obtained from BankID's development environment.
- **Reproducibility**: run `mvn -B test` — the verifier tests run the real PKIX `CertPathValidator` and signature checks without network or HSM: the real fixtures against the pinned roots, the negative paths against in-memory `TestPki` roots. Some service, controller, gatekeeper-client and fixture tests also use Mockito doubles. See `PEER_REVIEW_GUIDE.md` for the full list of reproducible assertions; the substantive-fix history is preserved in the Git commit log.

Known limitations are documented in `PEER_REVIEW_GUIDE.md` and `THREAT_MODEL.md` at the repository root.

## Companion repositories — the triadic system (since v1.2.0)

This repository is the financial-entity-side artefact of a three-component reference implementation. The triadic system together operationalises the data-minimised quadruple-triangulation model described in the companion academic articles (Article 1 §6.2, Article 2 §9.3), over four data sources — Getswish AB's allocation register, the gatekeeper audit log, the RIX-INST settlement log and the recipient-side transaction registration — of which the code produces the gatekeeper audit log and the other three are external (see `CROSS_REFERENCE.md`):

- **hsm** — this repository, financial-entity-side HSM attestation verification core: <https://github.com/niklasgillstrom/hsm> ([10.5281/zenodo.19930310](https://doi.org/10.5281/zenodo.19930310), concept DOI)
- **gatekeeper** — NCA-operated certificate-issuance gate; from v1.1.0 also exposes `POST /api/v1/verify` for settlement-time signature verification: <https://github.com/niklasgillstrom/gatekeeper> ([10.5281/zenodo.19930395](https://doi.org/10.5281/zenodo.19930395), concept DOI)
- **railgate** — central-bank settlement-rail enforcement (RIX-INST in Sweden; generalisable to TIPS, FedNow, FPS, NPP): <https://github.com/niklasgillstrom/railgate> ([10.5281/zenodo.19952991](https://doi.org/10.5281/zenodo.19952991), concept DOI)

The hsm reference does not call gatekeeper's settlement-time verification endpoint directly — that path is exercised by railgate at the central-bank settlement layer. hsm interacts with gatekeeper at certificate issuance time via the two-step verify/confirm protocol (see "Four-phase supervisory issuance flow" above).

## How to cite

See `CITATION.cff` for citation metadata. GitHub renders a "Cite this repository" button from this file once the repo is public.

## License

MIT — Niklas Gillström <https://orcid.org/0009-0001-6485-4596>. Full text in `LICENSE`.
