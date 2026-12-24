# FE integration guide — hsm

This document is for a financial entity (FE) integrating the gatekeeper-witnessed verification protocol into its existing certificate-issuance pipeline. In the Swish architecture the FE is GetSwish AB, but the same pattern applies to any FE that issues cryptographic certificates to technical providers (TLs) operating HSM-attested keys on the FE's behalf under DORA Regulation (EU) 2022/2554 Article 6(10) + Article 28(1)(a).

This repo is **not a deployable standalone service** in the way the sibling `gatekeeper` repo is. It is a **reference implementation of the FE-side integration pattern**: working code for each component the FE needs, plus interfaces where the FE plugs in adapters against its own internal infrastructure. The FE owns the certificate-issuance pipeline; this repo shows where to insert the gatekeeper-verify call, where to insert the gatekeeper-confirm call, what to retain afterwards, and what data the supervisor will triangulate against during inspection.

The audience is a **systems / integration engineer** at the FE who has been asked to wire DORA Article 6(10) verification into the FE's certificate-issuance pipeline. Operational responsibilities, regulatory framing and inspection procedures live in the sibling gatekeeper repo's `SUPERVISORY_OPERATIONS.md` and `FORENSIC_INSPECTION.md`.

**Triadic system note (since v1.2.0).** The reference architecture now includes a third companion artefact — `railgate/` — for settlement-time enforcement at the central-bank rail (RIX-INST in Sweden; TIPS, FedNow, FPS, NPP elsewhere). railgate calls gatekeeper's `POST /api/v1/verify` endpoint at settlement time. From an FE-integration perspective, railgate is **out of scope for this guide** — the FE does not interact with railgate directly. The FE integrates with gatekeeper at certificate issuance (the flow this guide describes); railgate operates downstream at the central-bank settlement layer using the cryptographic artefacts the FE has already produced and registered. Implementing the gatekeeper-issuance integration described in this guide is sufficient for the FE-side responsibility; the settlement-rail enforcement layer is the central bank's deployment concern.

---

## 1. What this repo provides

| Component | Role | Production-trustable as-is? |
| --- | --- | --- |
| `verification/SecurosysVerifier`, `verification/YubicoVerifier` | Vendor-specific HSM attestation verifiers; pin real vendor roots; PKIX-validated chain + signature + non-extractability check. Since 1.7.0 the Yubico verifier also reports firmware, FIPS indicator and FIPS-approved flag | Yes; verified against the real YubiHSM 2 and Securosys Primus fixtures (`RealAttestationFixtureTest`) |
| `verification/ThalesLunaVerifier`, `verification/Crypto4AVerifier`, `verification/FortanixVerifier`, `verification/NShieldVerifier` | Thales Luna, Crypto4A QASM, Fortanix DSM and Entrust nShield verifiers; pin their vendors' anchors (Thales and Crypto4A by key, Entrust the bare KWARN-1 key) | Yes, with a caveat: verified only against the vendors' published samples (Thales's test vector, the PKI Consortium's Crypto4A message, Fortanix's documented sample; Entrust's two example bundles carry a warrant type the verifier refuses), not against an attestation of an RSA-4096 key, which the default key policy requires |
| `verification/TrustAnchors` + `service/TrustAnchorConfiguration` *(1.7.0)* | The trust anchors the nine verifiers start from: the pinned constants, or the FE's own copies of the manufacturers' roots under `swish.trust-anchors.<key>` | Yes; without configuration every verifier holds its pinned anchor |
| `verification/AzureHsmVerifier`, `verification/GoogleCloudHsmVerifier`, `verification/MarvellAttestation`, `verification/MarvellHsmVerifier` | Marvell-based verifiers (Azure, Google, physical Marvell); Marvell roots from Microsoft's validator, Google owner root | **No**: never valid until a real Azure / Google / Marvell attestation confirms the Marvell format (`MARVELL_FORMAT_UNCONFIRMED`) |
| `gatekeeper/GatekeeperClient` (interface) + `HttpGatekeeperClient` | The FE → NCA verify/confirm RPC, two-step protocol | Yes — `mode=http` against the NCA's published gatekeeper URL |
| `gatekeeper/ReceiptVerifier`, `gatekeeper/ReceiptCanonicalizer` | Validates the gatekeeper's signature over the canonical form of the receipt, under a trusted gatekeeper key | Yes |
| `gatekeeper/GatekeeperKeyRegistry` | Trusted set of gatekeeper signing certificates | Yes — populate via `swish.gatekeeper.trusted-keys` |
| `service/AttestationService`, `controller/AttestationController` | End-to-end FE-side endpoint that takes CSR + attestation + BankID-signed mandate from a TL, runs the four-phase pipeline, returns issued cert | Reference flow only — adapt the wiring into the FE's own controller layer |
| `issuance/IssuanceClient` (interface) + `MockIssuanceClient` | Mock CA that issues a certificate for the CSR's public key locally for the reference flow (fixed subject; the CSR's subject is not read) | **No** — replace with the FE's real CA integration |
| `service/SignatoryRightsVerifier` (interface) + `FailClosedSignatoryRightsVerifier` + `MockAgreementRegistrySignatoryRightsVerifier` | Checks that the person who signed with BankID is an authorised signatory for the organisation and Swish number | **No** for production — write a custom adapter against the FE's actual signatory-rights database |
| `service/BankIdService` | BankID signature verification (operational precondition for issuance) | Reference structure — adapt to the FE's actual BankID provider integration |

The nine vendor verifiers, the gatekeeper-client + receipt-validation layer, and the verification-pipeline orchestration in `AttestationService` are usable directly. The CA, signatory-rights and BankID integrations are FE-specific and require adapter work.

---

## 2. Where to insert the gatekeeper protocol in the FE's pipeline

The four-phase supervisory issuance flow described in Gillström (in preparation, CMLJ and CLSR) is:

```
Phase 1 — Local verification (FE side)
  · Parse CSR + attestation submitted by TL
  · Run the vendor verifier (one of the nine; see README "Supported HSM Vendors")
    → must pass
  · Verify BankID-signed mandate → must authorise this TL
  · Verify signatory rights against FE's own registry → must permit issuance

Phase 2 — gatekeeper.verify
  · Submit canonical attestation evidence to NCA's gatekeeper
  · Receive signed verification receipt with verificationId

Phase 3 — Issuance (FE side)
  · FE's CA issues a certificate for the CSR's public key; the subject is
    set from the FE's own register, the CSR's subject is not read
  · Persist the issuance record (CSR fingerprint, cert serial, verificationId,
    receipt PEM, BankID signature, attestation) for DORA Article 28(6)
    retention (5 years minimum)

Phase 4 — gatekeeper.confirm
  · Submit issued cert to NCA's gatekeeper
  · Gatekeeper verifies issued cert's public key matches the attested key
  · Gatekeeper logs the issuance closure in its hash-chained audit trail
```

In an FE that has an existing CSR-issuance pipeline, the integration points are:

- **Before** the FE's CA signs anything: insert Phase 1 (local verification) + Phase 2 (`gatekeeper.verify`). If either fails, abort issuance with a 4xx to the TL — the FE has not satisfied its Article 6(10) duty and a sanction-bearing breach would result if it proceeded.
  The reference `AttestationController` answers 200 for every stage and reports the outcome in the body (`stage`, `errors`); the status codes in this guide are for the FE's own pipeline, which maps the stages to them.
- **After** the FE's CA returns a signed cert but before the cert is delivered to the TL: insert Phase 4 (`gatekeeper.confirm`). If `confirm` fails (e.g., gatekeeper rejects on public-key mismatch or registry anomaly), the FE must NOT deliver the cert; revoke it immediately.
  The reference `verifyAndIssue` keeps to this since 1.8.0: in the stages `ISSUED_BUT_GATEKEEPER_CONFIRM_FAILED` and `ISSUED_BUT_CONFIRM_NOT_CLOSED` its response carries the certificate's serial number, issuer, subject, validity and issuance id, and not the certificate (`certificate.certificatePem` has no value). Until 1.7.0 both responses carried the PEM. The reference holds no escrow: the certificate is the CA's to produce again by issuance id or serial number, for a retried `confirm` or for revocation.

The reference flow in `AttestationService.verifyAndIssue(...)` shows the orchestration in one place. The FE's production code can follow the same sequence or split it across services, as long as the four phases happen in order and the second/fourth complete before any production-trust signal (cert delivery to TL, registration in payment infrastructure, etc.) is emitted.

---

## 3. Adapters the FE must implement

### 3.1 `SignatoryRightsVerifier`

The shipped implementations are:

- `FailClosedSignatoryRightsVerifier` — production-safe default; rejects every query. Activated by `swish.signatory-rights.mode=fail-closed`.
- `MockAgreementRegistrySignatoryRightsVerifier` — reads a JSON config file. Activated by `swish.signatory-rights.mode=mock-registry`. Not authoritative.

Production: implement `SignatoryRightsVerifier` against the FE's authoritative source for "is this TL authorised to request a payment-signing cert under this organisation's agreement". For Swish, this is the GetSwish agreement registry, joined with Bolagsverket's authorised-signatory data. The adapter answers two questions per request:

1. Is the requesting organisation a current Swish-agreement holder?
2. Is the BankID-signed mandate's signatory currently registered as authorised to sign on that organisation's behalf?

Activate via `swish.signatory-rights.mode=<your-adapter>`. The default fail-closed mode means: **no production cert can be issued until this adapter is implemented**. That is intentional.

### 3.2 BankID integration

`BankIdService` ships as a verifier of BankID XML-DSig structure but does not connect to a live BankID provider. The FE's production deployment connects to the FE's contracted BankID provider (BankID Direkt API, or a re-seller). The adapter needs to:

- Establish the mandate as a currently-signed-by-authorised-signatory document at request time.
- Cache the BankID signature for the audit record.

The reference verifier validates the XML-DSig structure that comes back from a real BankID flow, so the cryptographic-validation layer is reusable; only the BankID-API integration is FE-specific.

Whoever starts the BankID sign order, in the reference flow the technical supplier, has two things to get right *(1.9.0)*:

- **The text shown to the signatory** (`userVisibleData`) is the mandate text for the request and nothing else: `swish.bankid.visible-text-template` with the organisation number, the Swish number and the number of certificates filled in, by default

  ```
  Fullmakt för Swish-certifikat
  Organisationsnummer <organisationsnummer>, Swish-nummer <Swish-nummer>
  Högst <antal> certifikat
  ```

  Any other wording is refused with `BANKID_VISIBLE_TEXT_MISMATCH`. The FE publishes its template to the technical suppliers it accepts; `BankIdConsentPolicy.visibleTextFor(…)` gives the text for a request.
- **The signature is made after this service started** and is at most 15 minutes old. One from before a restart is refused with `BANKID_SIGNATURE_BEFORE_START`: the record of used signatures does not survive a restart, so the signatory signs anew.

### 3.3 Issuing CA (`IssuanceClient` / replacement for `MockIssuanceClient`)

The mock `MockIssuanceClient` signs CSRs with an ephemeral in-process test CA. Production: wire the FE's actual CA — common patterns are:

- **EJBCA** integration via REST/SOAP API.
- **Microsoft AD CS** via DCOM / certreq.
- **Custom in-house CA** — direct PKCS#11 access to the CA's signing HSM.

Replace `MockIssuanceClient` with an `IssuanceClient` implementation that takes the `CertificateRequest` (carrying the CSR) + verificationId and returns the signed cert as an `IssuedCertificate`. The certificate's subject has to name the customer of the request, as Getswish issues a Swish customer certificate: `C=SE, O=<organisation number>, CN=<Swish number>`, with exactly one `O` and one `CN`. gatekeeper 1.9.0 compares the two numbers with the verification and registers no certificate that names another customer (`ANOMALY_CUSTOMER_MISMATCH`). A key gets one certificate for a Swish number: a request for a key and Swish number that already have one is refused by the gatekeeper at verify (409 `KEY_ALREADY_REGISTERED`), so a renewal starts with a new key in the HSM. `IssuedCertificate.certificatePem` must carry the issued certificate: `AttestationService` sends it to the gatekeeper at confirm. The verificationId must be retained alongside the cert in the FE's issuance record (DORA Article 28(6)).

---

## 4. Configuration — production environment variables

| Variable | Purpose | Production value |
| --- | --- | --- |
| `SWISH_GATEKEEPER_MODE` | Gatekeeper client backend | `http` |
| `SWISH_GATEKEEPER_URL` | NCA's published gatekeeper URL | `https://gatekeeper.fi.se:8443` (or jurisdictional equivalent) |
| `SWISH_GATEKEEPER_COUNTRY_CODE` | ISO-3166-1 alpha-2 jurisdiction code | `SE` (or relevant Member State) |
| `SWISH_GATEKEEPER_TIMEOUT_MS` | Time for one call, from connecting to the last byte of the answer *(since 1.9.0; until then to the response headers)* | `5000` (or higher for cross-border traffic) |
| `SWISH_GATEKEEPER_TRUSTED_KEYS` | Newline- or comma-separated PEMs of NCA gatekeeper signing certs that this FE accepts | The NCA's published certificate from `GET /v1/gatekeeper/keys` |
| `SWISH_SIGNATORY_RIGHTS_MODE` | Signatory-rights adapter | The FE's custom adapter name; **must not stay at `fail-closed`** in production |
| `SWISH_CALLER_BINDING` | Bind the caller's transport certificate to the request (`CallerPolicy`) | `required` (the default), with `SERVER_SSL_CLIENT_AUTH=need` and the Swish CA in `server.ssl.trust-store` |
| `SWISH_ISSUANCE_MODE` | CA backend | The FE's custom integration; **must not stay at `mock`** in production |
| `SWISH_BANKID_VISIBLE_TEXT_TEMPLATE` | The mandate text the signatory has to have approved (`swish.bankid.visible-text-template`, since 1.9.0), with `<organisationsnummer>`, `<Swish-nummer>` and `<antal>` | Empty (the built-in three lines, §3.2), or the FE's own wording with the three placeholders |
| `SWISH_RATE_LIMIT_CAPACITY` / `SWISH_RATE_LIMIT_PERIOD_SECONDS` | Requests per caller before 429 (`swish.limits.rate.*`, since 1.9.0); the caller is the TLS client certificate, or without one the peer address | `60` / `60` (the defaults), or what the FE's technical suppliers need |
| `SWISH_KEY_POLICY_REQUIRE_FIPS_APPROVED_MODE` | Require an attested FIPS-approved flag (since 1.7.0) | `false` (default) unless every signing key must come from an attestation stating FIPS-approved mode: only a YubiHSM 2 attestation with the flag can meet it, the reference YubiHSM 2 carries none, and every other vendor is refused (`FIPS_MODE_NOT_IN_ATTESTATION_FORMAT`) |
| `SWISH_TRUST_ANCHOR_<KEY>` | PEM file replacing a pinned trust anchor (`swish.trust-anchors.<key>`, since 1.7.0); `<KEY>` is `YUBICO`, `SECUROSYS`, `MARVELL`, `GOOGLE_OWNER`, `THALES`, `CRYPTO4A`, `FORTANIX` or `ENTRUST` | Empty (pinned anchor), or the root the FE obtained from the manufacturer; a file that is not of the pinned anchor's form stops start-up. Not tested as environment variables (README, "Replacing a trust anchor") |

The mTLS client certificate the FE presents to the gatekeeper, and the trust store for the gatekeeper's certificate, come from a Spring Boot SSL bundle named by `swish.gatekeeper.ssl-bundle` (`spring.ssl.bundle.jks.<name>.keystore.*` / `.truststore.*`, or the `pem` equivalents). When the property is empty the JVM defaults apply (`-Djavax.net.ssl.keyStore=...`). `swish.gatekeeper.url` must be `https://`. If the gatekeeper signs receipts with anything other than SHA256withRSA, set `swish.gatekeeper.signature-algorithm` to the same algorithm.

---

## 5. Audit and retention obligations on the FE side

The FE's own audit record must cover what the gatekeeper's audit log does **not** cover:

| Datum | Where the FE must record it | Retention |
| --- | --- | --- |
| CSR submitted by TL (DER bytes) | FE's issuance record | DORA Article 28(6) — minimum 5 years |
| Attestation blob submitted by TL | FE's issuance record | Same |
| Local-verification result (per-vendor verifier; since 1.7.0 with `hsmFirmwareVersion`, `hsmFipsIndicator`, `hsmFipsApprovedMode` for Yubico) | FE's issuance record | Same |
| `verificationId` returned by gatekeeper | FE's issuance record | Same |
| Gatekeeper receipt PEM (signed) | FE's issuance record | Same |
| BankID-signed mandate | FE's issuance record | Same |
| Issued cert serial number | FE's issuance record | Same |
| `confirm` response from gatekeeper | FE's issuance record | Same |
| Cert revocation status over lifetime | FE's CRL / OCSP | Per the FE's CA policy |

Periodic data triangulation by the supervisor (described in the gatekeeper repo's `SUPERVISORY_OPERATIONS.md` §3.5) cross-references the FE's issuance record (this repository's audit data, not the gatekeeper's) with the gatekeeper's audit log and the issuing CA's CRL/OCSP. An issued cert without a matching `verificationId`+receipt in the FE's own record is a self-flagged Article 6(10) breach.

The FE retains these records under the FE's own retention infrastructure — separate from the gatekeeper's. There is no shared-storage assumption. From gatekeeper 1.6.0 the gatekeeper also keeps the submitted verification request, attestation evidence included, so the supervisor no longer depends on the FE's copy; the FE's own obligation is unchanged. From gatekeeper 1.7.0 each gatekeeper audit entry also carries the key's inventory fields (key fingerprint, certificate serial and issuer, HSM vendor and serial, registry status, firmware, FIPS-approved flag), and the gatekeeper can run a triangulation inquiry over bank and operator reports and its registry; in the Swish case the operator report would come from the FE. No FE-side code submits such a report.

---

## 6. Operational concerns

### 6.1 Gatekeeper unavailability

If the gatekeeper RPC times out or returns an error during `verify`, the FE **must not** issue the cert — Article 6(10) verification has not completed. The reference `HttpGatekeeperClient` propagates the failure as `GatekeeperException`; `AttestationService` treats it as fatal. Production behaviour:

- Retry idempotently on transient network errors (the `verify` call is read-only with respect to gatekeeper state until the receipt is signed).
- If retry fails, return a 503 to the TL with a documented "verification temporarily unavailable" code; the TL retries later.
- Surface the failure to FE operations (alert pipeline). Persistent failures of the gatekeeper call ARE supervisable events under DORA Article 17 — a TL can complain to EBA that the FE is denying issuance because of NCA infrastructure.

### 6.2 `confirm`-call failure after a successful `verify` and `issue`

If the FE's CA issues the certificate but then `gatekeeper.confirm` fails (e.g., public-key mismatch detected by the gatekeeper, or transient network failure), the FE has issued a cert that is not closed in the gatekeeper's loop. Recovery procedure:

- **Public-key mismatch** — the issued cert's public key does not match the attested key. This is an integrity failure: revoke the cert immediately, alert FE operations, surface to NCA. The cert MUST NOT be delivered to the TL.
- **Another customer in the certificate, or a second certificate for the key** *(gatekeeper 1.9.0)* — the gatekeeper answers 409 with `ANOMALY_CUSTOMER_MISMATCH` when the certificate's subject does not name the customer of the verification, and with `ANOMALY_CERTIFICATE_ALREADY_REGISTERED` when the key already has a certificate for the Swish number. hsm reports either as `ISSUED_BUT_GATEKEEPER_CONFIRM_FAILED` with the gatekeeper's answer quoted. Neither is transient: do not retry, revoke the cert, and correct the CA integration (§3.3).

Nothing in hsm revokes a certificate. Revoking is done by the operator at the issuing CA.
- **Transient network failure** — retry `confirm` indefinitely until acknowledged. Do not deliver the cert to the TL until `confirm` completes. The FE may retain the issued cert in escrow for a bounded window before treating the failure as terminal and revoking.

The audit record (`IssuanceResponse`) keeps the gatekeeper's confirmation with its signature and signing certificate since 1.8.0 (`confirmResponse.signatureBase64`, `confirmResponse.signingCertificatePem`), so `ReceiptVerifier.verifyConfirmation` can be run on it again from the record alone (`IssuanceConfirmResponseSummary.toConfirmResponse()`), as `verify` can on the receipt. Until 1.7.0 the record said the loop was closed without the signature that showed who had said so.

### 6.3 Receipt validation

Every receipt the FE receives from the gatekeeper must be validated against the trusted gatekeeper certificates in `swish.gatekeeper.trusted-keys` before being relied on. `ReceiptVerifier.verify(receipt)` does this and returns true or false: it (i) parses the signing certificate the receipt carries, (ii) requires that certificate's public key to be one of the trusted keys, and (iii) verifies the signature over the receipt's canonical bytes under that trusted key with `swish.gatekeeper.signature-algorithm`. `AttestationService` then requires the receipt to approve the CSR's key and to belong to this request: issued within 5 minutes, with the country, supplier, key purpose and HSM vendor the request sent and the key properties of a compliant key. If any of this fails, treat it as if the gatekeeper had returned an error — do NOT proceed with issuance. A gatekeeper 1.7.0 receipt also carries `hsmFirmwareVersion`, `hsmFipsIndicator` and `hsmFipsApprovedMode`, outside its signed form; `HttpGatekeeperClient` ignores them, and the FE reports its own locally computed values.

The FE's trusted-keys list is updated whenever the NCA rotates its receipt-signing key. The NCA publishes both active and retired keys via `GET /v1/gatekeeper/keys`; the FE polls or watches this endpoint and refreshes `swish.gatekeeper.trusted-keys`. Receipts signed under retired keys remain verifiable for the 5-year retention horizon — the registry includes retired keys for that reason.

---

## 7. Compliance summary

The FE's integration of this pattern, properly wired, satisfies:

- **DORA Article 6(10)** — verification of compliance with cryptographic-control contractual provisions, evidenced by the gatekeeper-signed receipt.
- **DORA Article 28(1)(a)** — full responsibility irrespective of outsourcing, evidenced by the FE's own audit record covering CSR, attestation, BankID mandate and signed receipt.
- **DORA Article 28(6)** — 5-year retention of records relating to ICT third-party service providers, satisfied by the FE's record-keeping per Section 5.
- **DORA Article 30(2)(c)** — contractual provisions on authenticity, integrity and confidentiality of data, satisfied because the verifier rejects attestations that fail the cryptographic checks before issuance.

The FE's integration is **not** a substitute for a real CA, real BankID, or real signatory-rights infrastructure. Those remain FE-specific obligations that this reference does not deliver.

---

## 8. Pre-production checklist

Before the FE's first production traffic:

- [ ] `swish.gatekeeper.mode=http` and `swish.gatekeeper.url` points at the NCA's gatekeeper deployment
- [ ] `swish.gatekeeper.trusted-keys` is populated from the NCA's `GET /v1/gatekeeper/keys` and a refresh job is scheduled (weekly or per NCA policy)
- [ ] mTLS client certificate is provisioned and presented by the FE's HTTP client to the gatekeeper
- [ ] The API listens with mTLS (`server.ssl.client-auth=need`, Swish CA in the trust store) and `swish.caller-binding` is `required`
- [ ] `swish.signatory-rights.mode` is set to the FE's custom adapter (NOT `fail-closed`, NOT `mock-registry`)
- [ ] `swish.issuance.mode` is set to the FE's custom CA integration (NOT `mock`)
- [ ] BankID integration is connected to the FE's contracted BankID provider
- [ ] Every accepted technical supplier shows the signatory the mandate text of `swish.bankid.visible-text-template` and nothing else (§3.2)
- [ ] The CA integration issues each certificate as `C=SE, O=<organisation number>, CN=<Swish number>` (§3.3)
- [ ] `swish.limits.rate.capacity` fits the accepted technical suppliers' traffic (§4)
- [ ] FE's issuance record schema captures all the fields in Section 5 with at least 5-year retention
- [ ] `verify` failure returns 503 to the TL; alert pipeline is configured
- [ ] `confirm` failure recovery procedure is documented and exercised
- [ ] `ReceiptVerifier.verify(...)` is called on every received receipt and a failed verification is fatal
- [ ] Negative test: deliberate verification failure (corrupt attestation) results in a 4xx to the TL with no cert issuance
- [ ] The pinned trust anchors have been compared with the roots obtained from the manufacturers (README, "Production"), and any `swish.trust-anchors.<key>` override shows the expected SHA-256 in the start-up log (logged at INFO)
- [ ] `swish.key-policy.require-fips-approved-mode` is set deliberately: `true` refuses every vendor except a YubiHSM 2 whose attestation states FIPS-approved mode

When every box is ticked, the FE-side integration is ready to accept TL traffic.
