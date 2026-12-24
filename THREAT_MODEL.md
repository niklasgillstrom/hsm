# Threat model — hsm

**Scope.** Threat model for the HSM attestation verification library and the BankID-based certificate-issuance flow surrounding it. The companion repositories `gatekeeper/` (supervisory gatekeeper API + settlement-time signature verification endpoint) and `railgate/` (central-bank settlement-rail enforcement) have their own threat models covering threats specific to those layers. This document focuses on threats specific to the financial-entity side.

**v1.3.0 scope.** v1.2.0 carried no code changes relative to v1.0.0; v1.3.0 does — see `PEER_REVIEW_GUIDE.md`.

**v1.4.0 scope.** A second documentation-versus-code pass found statements in this document that the code did not meet: the BankID step was described as binding the authorisation act (it bound an identity, not an act to a request); the confirm step was described as checking the returned `verificationId` (it did not); personal-number masking was described as preserving the first 6 digits (the code preserves the first 8); and failure paths were described as returning "bounded error enums" (they return free-text strings). The code has been changed where the described protection was the right one, and this document has been corrected where the description was wrong. Each correction is marked *(v1.4.0)* below; `CHANGELOG.md` records the full account.

**v1.5.0 scope.** Four further statements did not match the code: the confirm response was described as cryptographically bound to the verify step (it carries no signature), the residual-risk section still described the Step-7 confirmation nonce as missing (the confirm echoes a server-issued `confirmationNonce`, covered by the receipt signature since wire format `v2`), `GatekeeperKeyRegistry` was described as distinguishing active and retired keys (it does not), and cloud-HSM attestations without a verified owner chain were described as rejected (no owner chain is checked). Each correction is marked *(v1.5.0)* below.

**v1.7.0 scope.** Three additions bear on this document. The Yubico verifier reports what an attestation states about the HSM's firmware and FIPS mode, and `swish.key-policy.require-fips-approved-mode` can require an attested FIPS-approved flag (Spoofing, residual risks). Every pinned trust anchor is now locked by `TrustAnchorPinningTest` (Spoofing, mitigations). Each anchor's comment block names the manufacturer's source, and `swish.trust-anchors.<key>` can replace a pinned anchor with an operator's file (Spoofing, mitigations and residual risks). Nothing else in the threat surface of this repository changed; the gatekeeper's evidence-chain changes are in `gatekeeper/THREAT_MODEL.md`.

**Assumptions out of scope.** The hardware platform on which the code runs, the operating system, the JVM, and the wider network are not modelled here. For the operational environment of the case study deployment, see `HARDWARE_BASELINE.md` §3.1 (locked rack, dual-ISP, UPS, FDE with manual unlock, dual switches, Wazuh SIEM, gapless audit log pipeline). The threat model below treats those as sound and focuses on what the Java code itself can and cannot guarantee.

**Framework.** STRIDE. Each section lists: (a) assets at risk, (b) attack vectors considered, (c) mitigations present in the reference code, (d) residual risks.

---

## Spoofing

### Assets at risk

- **Attested signing key identity.** A CSR-plus-attestation-evidence that claims a signing key was generated in a certified HSM must not pass verification unless that claim is cryptographically supported.
- **BankID-authenticated signatory identity.** `usrVisibleData` / `usrNonVisibleData` in the BankID response must not be attacker-controllable.

### Attack vectors

1. Attacker forges an HSM attestation chain (synthesises an attestation certificate that claims origin in a real Securosys / Yubico / Azure / Google HSM).
2. Attacker submits a legitimate-looking BankID signature XML that has been tampered to replace the signed content.
3. Attacker constructs a certificate chain whose issuer/subject strings contain "Yubico" or "Securosys" but do not actually chain to the vendor root (historical weakness — see below).

### Mitigations

- **Pinned trust anchors** — every one of the nine verifiers embeds its trust anchors (one or more) as Java text-block constants in the verifier source and parses it in the constructor with `CertificateFactory.generateCertificate(...)`. A parse failure throws `IllegalStateException`; Spring Boot refuses to start — the deploy is fail-closed, not fail-open. The Securosys Primus root and the Yubico YubiHSM root are real vendor-issued roots (Yubico SHA-256 `09:4A:3A:...:B7:24`, sourced from `developers.yubico.com/YubiHSM2/Concepts/yubihsm2-attest-ca-crt.pem`). `AzureHsmVerifier` and `GoogleCloudHsmVerifier` share `MarvellAttestation`, which pins the two Marvell roots in Microsoft's MIT-licensed validator (the LiquidSecurity root reissued 2024-07-25 to 2034-07-23 with the same key as the 2015 root, and the LiquidSecurity 2 root); Google additionally pins its owner root "Hawksbill Root v1 prod" from Google's `verify_attestation_chains.py` and requires the owner card and partition certificates to carry the manufacturer card and partition keys, with no other certificate in the bundle. Microsoft's validator also checks a partition chain, but its root is a self-signed certificate taken from the submitted bundle, so it is not used. Thales Luna, Crypto4A and Fortanix pin their vendors' root certificates (Thales and Crypto4A by key), Entrust nShield the bare KWARN-1 public key.
- **Pinned anchors locked by a test** *(1.7.0)* — `TrustAnchorPinningTest` asserts, for every pinned anchor, its subject, SHA-256 and validity, that each certificate is self-issued and its self-signature verifies, the pinned key hashes, and that the verifier built by its no-argument constructor holds exactly that anchor (values in `README.md`, "Production"). A constant changed in the source, accidentally or otherwise, fails the build. The test does not establish that a value is the manufacturer's; that comparison remains the reader's.
- **Manufacturer sources and operator-replaceable anchors** *(1.7.0)* — each comment block names the manufacturer's published file where one is known, so the reader knows what to compare against; every anchor is confirmed against the manufacturer's own material (`README.md`, "Production"). A deployer who has obtained a root itself can configure it under `swish.trust-anchors.<key>`; `TrustAnchors.load` accepts it only as a PEM file of the pinned anchor's form (one self-signed certificate of the same key type and curve, one or more for Marvell, a P-521 `PUBLIC KEY` for Entrust) and otherwise stops start-up. The INFO line names the file and its SHA-256, and a WARN gives both the override's and the pinned SHA-256 when they differ.
- **PKIX `CertPathValidator`** — for Securosys, Yubico and Fortanix, chain validation uses `java.security.cert.CertPathValidator.getInstance("PKIX")` with `PKIXParameters` anchored at the pinned root. Thales Luna, Crypto4A and Entrust nShield verify each signature explicitly up to their pinned root keys. `BasicConstraints`, `KeyUsage`, path length, and validity dates are enforced by the JCA path validator, not by an ad-hoc loop. The Marvell chains are the exception: they are matched by issuer name and signature, as Microsoft's and Google's tools match them, without validity-date or BasicConstraints checks, because neither vendor publishes the profile of its card and partition certificates.
- **BankID XML-DSig signature verification** — `BankIdService.verify()` uses `javax.xml.crypto.dsig.XMLSignatureFactory` with `KeySelector.singletonKeySelector(userCert.getPublicKey())` against the BankID XML. If the signature does not validate, `BankIdResult.invalid(...)` is returned. This closes the vector where `usrVisibleData` was previously attacker-controllable. The validation runs with XML Signature secure validation set on the context itself *(1.9.0)*, so the system property that turns the JDK's default off for the whole process does not reach it.
- **Strict ID attribute scoping** — `BankIdService.markBankIdSignedDataId(doc)` registers `Id` as the XML-DSig reference target *only* on the designated BankID signed-data element, not on arbitrary elements. This prevents ID-attribute confusion attacks where an attacker could register a colliding `Id` on a manipulated element.

### Residual risks

- **Compromised vendor root CA.** If the HSM manufacturer's CA is compromised, the verifier would accept attestations for attacker-controlled "HSMs". Out of scope for the library; HARDWARE_BASELINE.md does not claim protection against a compromised or colluding manufacturer either (§6, row 10, and §7).
- **A trust anchor replaced through configuration** *(1.7.0)*. Whoever can set `swish.trust-anchors.<key>` or write the named file before start-up can make a verifier trust a root of their choosing that has the pinned anchor's form. The WARN records it, but hsm has no endpoint reporting the active anchors, so only the start-up log shows an override, and at a log level above INFO only the WARN remains. An override is not checked for validity (only logged), BasicConstraints, key usage or key size, and the Thales, Crypto4A and Fortanix key-hash checks apply only to the pinned constants. The configuration and the files are to be protected like the deployment itself.
- **Cloud-HSM attestation format unconfirmed.** `MarvellAttestation` follows Marvell's "LiquidSecurity HSM - Software Key Attestation" page, Marvell's `verify_pubkey.py`, Microsoft's parser and Google's sample, but no real Azure or Google attestation has been run through it. Neither cloud vendor's tool binds the attestation to a public key: Microsoft's reads attributes and the key's name and version, Google's reads no attributes. The JWK in the Azure JSON and the cloud APIs' get-public-key results are not covered by the HSM's signature, so taking the key from them means trusting the cloud provider *(until 1.6.0 `AzureHsmVerifier` took the key from that JWK)*. The binding here is the modulus (`0x0120`) or EKCV (`0x1003`, SHA-256 of the DER public key) inside the signed blob; both are in Marvell's attribute table and example. Marvell's own `verify_pubkey.py` looks for the 6-hex-digit KCV anywhere in the parsed text, so a match inside the modulus or another value would pass it; here each attribute is compared field by field and a 3-byte KCV never binds on its own. Until a real attestation confirms the layout, both verifiers add `MARVELL_FORMAT_UNCONFIRMED` and never report a valid attestation.
- **Firmware 2.x signature check.** Microsoft's validator checks a firmware 2.x signature by raising it to the public exponent and comparing only the trailing 32 bytes with SHA-256 of the data. Without a padding check, a cube root modulo 2^256 forges that under e = 3; the check is therefore accepted only for e ≥ 65537 (`MarvellAttestationTest.smallExponentForgeryIsRefused`).
- **BankID CA compromise.** Same structural residual risk at the eID layer.
- **FIPS-approved mode is stated, not certified** *(1.7.0)*. `hsmFirmwareVersion`, `hsmFipsIndicator` and `hsmFipsApprovedMode` repeat what a YubiHSM 2 attestation states, from a chain that validated to the pinned root. Nothing maps firmware to a FIPS 140 or Common Criteria certificate, the indicator (`41482.4.10`) is not interpreted, and no real attestation carrying the FIPS-approved flag (`41482.4.12`) is in the repository, so the requirement's success path is tested only with synthesized certificates and mocked verifier results. With `swish.key-policy.require-fips-approved-mode=true` every other vendor, and the reference YubiHSM 2 (which carries no flag), is refused: that is a statement about what these verifiers read, not about the HSMs.
- **Clock skew.** PKIX checks validity dates against local clock. Material compromise of the host clock could allow an expired certificate to verify. The case-study deployment mitigates this via GPS-PPS time sync (HARDWARE_BASELINE.md §3.1 time-sync); the code itself trusts the clock.

---

## Tampering

### Assets at risk

- **Attestation evidence content** — the XML / JSON / binary blob submitted to the verifier.
- **BankID XML signed payload** — the `Signature`, `SignedInfo`, and `Reference` subtrees.
- **OCSP response** — the freshness / status evidence for the user certificate.

### Attack vectors

1. **XXE attack on XML input.** Attacker submits attestation evidence or BankID XML with a DOCTYPE and external entity that triggers file reads, SSRF, or billion-laughs-style DoS.
2. **ID-attribute confusion in BankID XML-DSig.** Attacker puts a forged `Id` on a controlled element so `Reference URI="#x"` resolves to attacker content rather than the signed data.
3. **Regex-based parsing bypass.** Historical pattern: regex matched `<tag>...</tag>` and ignored attribute variations, CDATA, namespace prefixes, mixed content.
4. **OCSP byte-scanning false match.** Historical pattern: byte-scanning for `0x18 0x0F` (GeneralizedTime) or `0x02` (INTEGER) collided with encoded values elsewhere in the ASN.1 structure.

### Mitigations

- **XXE-protected `DocumentBuilderFactory`** in both `BankIdService` and `SecurosysVerifier`:
  - `DocumentBuilderFactory.newDefaultInstance()`, always the JDK parser, with secure processing and the `jdk.xml.*` resource limits on by default (pinned by an attribute-limit test)
  - `disallow-doctype-decl` enabled: any DOCTYPE is a fatal error, so there is no DTD, no external DTD, no declared entity and no entity reference beyond the five predefined ones; the separate entity and external-DTD switches had nothing left to act on and were removed in 1.6.0
  - XInclude off (the factory default)
- **DOM-based field extraction** (`getElementsByTagName` / `getElementsByTagNameNS`) replaces regex throughout.
- **Stricter ID-attribute scoping in BankID** — `markBankIdSignedDataId(doc)` only marks the one element that BankID's enveloping-signature profile expects as the signed-data root.
- **Structural OCSP parsing via BouncyCastle** — `BankIdService.checkOcsp()` uses `OCSPResp` / `BasicOCSPResp` / `SingleResp` and matches against the user certificate's `CertID.SerialNumber`, eliminating the byte-scanning collision surface. `BasicOCSPResp.getProducedAt()` is the authoritative source for OCSP time.
- **Public-key equality via `MessageDigest.isEqual`** — public-key equality comparisons across XML-extracted keys vs CSR keys use constant-time comparison where relevant.

### Residual risks

- **XXE in indirect consumers.** The library exposes `verify()` methods that take strings. Any caller that itself parses the same XML without XXE protection re-opens the hole. Addressed by having all parsing inside the library.
- **OCSP response freshness** *(closed in 1.6.0)*. `producedAt` must be at most `swish.bankid.max-signature-age` (default 15 minutes) old and not more than 5 minutes in the future, and so must `thisUpdate`. Until 1.6.0 no age was enforced, and BankID's responses carry no `nextUpdate`, so a signature and its response were accepted at any age.
- **Replay of a BankID signature.** Until 1.5.0 the binding limited a replay to the same organisation, Swish number and CSR, but not in number: the same key could be issued again and again. Since 1.6.0 the signature carries a mandate for N certificates (`hsm-mandate:v1`, N stated in the visible text) and any CSR, because the CSRs are created after the signature, one per call; each issuance uses one of the N, and the caller must be the company itself or the technical supplier that collected the signature (`CallerPolicy`). The record is in memory and is not shared between instances, so a deployment with several instances needs a shared store to close this across them; the 15-minute age limit bounds that window. A restart empties the record, and since 1.9.0 a signature whose OCSP response was produced before the service started is refused (`BANKID_SIGNATURE_BEFORE_START`): until 1.8.0 every signature of the last 15 minutes could be used again for its whole count after a restart. What remains is the second the service starts in, because an OCSP time carries no fraction of a second.

---

## Repudiation

### Assets at risk

- **Record of which signatory authorised an issuance.** BankID `signatoryPersonalNumber` + timestamp.
- **Record of which attestation was verified.** The device serial, chain, and result.

### Attack vectors

1. A signatory later denies having authorised an issuance.
2. An operator later denies that a particular attestation passed / failed verification.

### Mitigations

- **BankID signature verification** — the `usrVisibleData` the signatory saw is cryptographically bound to the BankID signature, and since 1.6.0 it must name the request's organisation number and Swish number, and the BankID order must come from an allowed relying party (`BankIdConsentPolicy`). Since 1.9.0 it must be the mandate text of `swish.bankid.visible-text-template` for the request and nothing else: until 1.8.0 the wording around the two numbers and the count was free, so an allowed relying party could have the signatory approve a text about something else that happened to contain them. Before 1.6.0 neither was checked: the binding sat only in `usrNonVisibleData`, which the signatory does not see, so a signature approved over an unrelated text authorised the request.
- **OCSP producedAt** — `BasicOCSPResp.getProducedAt()` provides an authoritative, Finansiell-ID-Teknik-signed timestamp for the user certificate's status at the time of issuance.
- **Structured logging** — SLF4J throughout the verifiers and services; every failure path emits `log.warn(...)` with context.

### Residual risks

- **No tamper-evident log in this repo.** The sibling gatekeeper repo is where receipt signing lives; since gatekeeper 1.7.0 its log can be sealed with an HSM-bound, attested key and time-stamped by an RFC 3161 TSA (`gatekeeper/THREAT_MODEL.md`). This repo's output is whatever the caller captures. A caller that uses plain stdout logs without downstream tamper-evidence gets plain stdout-level non-repudiation. The case-study operational deployment feeds logs into a Wazuh SIEM with chain-of-custody controls (HARDWARE_BASELINE.md §3.1).
- **Clock source trust.** Repudiation defence depends on the timestamp being correct. See Spoofing — clock skew.

---

## Information disclosure

### Assets at risk

- **Swedish personal number (`personalNumber`)** — personally identifying information subject to GDPR.
- **Attestation evidence** — not secret by design (HARDWARE_BASELINE.md §10), but caller-held copies should be handled as operational data.
- **Private keys** — by construction never in this code path: the library never sees an HSM's private key material.

### Attack vectors

1. Personal number leaks into debug logs or error responses.
2. Attestation evidence is treated as secret and lost, requiring re-issuance.
3. Exception stack traces expose internal state to unauthenticated callers.

### Mitigations

- **`maskPersonalNumber()` applied at response-construction site** *(description corrected v1.4.0)* — `AttestationService.java` calls `maskPersonalNumber(bankIdResult.getPersonalNumber())` when populating the outward `VerificationResponse`. What the code actually does: a personal number of 12 characters or more keeps its first **8** characters (YYYYMMDD) and has the remaining four replaced by `****`; a value shorter than 12 characters is returned **unmasked**, on the assumption that it is not a full personal number. This document previously described the masking as preserving the first 6 digits, which understated what is retained. The masking keeps raw four-digit birth numbers out of response bodies and downstream logs; it is not anonymisation.
- **The subject DN is not logged** *(v1.4.0)* — `BankIdService.extractDnField` previously logged the full distinguished name at WARN when `LdapName` failed to parse it. A BankID subject DN carries the personal identity number in `SERIALNUMBER` and the signatory's name in `CN`, so a malformed DN — reachable by submitting a malformed certificate — wrote both to the operational log. Only the parse-failure message and the requested field name are logged now.
- **No secret in attestation evidence.** Attestation evidence is publicly verifiable by design. Disclosure does not degrade security (HARDWARE_BASELINE.md §10 + attack-vector row 23).
- **Private key not in this code path.** The code verifies attestations; it never holds HSM private keys. `SignatoryRightsVerifier.check()` takes a personal number, an organisation number and a Swish number, no key material.
- **Structured responses, not stack traces** *(description corrected v1.4.0)* — failure paths return `VerificationResponse` / `IssuanceResponse` objects carrying an `errors` list and, for the issuance flow, a `Stage` enum recording which phase produced the outcome. The `errors` entries are **free-text strings**, not a bounded enum: this document previously called them "bounded error enums", which they have never been. The strings are written by the code (not derived from attacker input beyond exception messages) and the machine-readable classification is the `Stage` enum plus the leading error codes (`CSR_SIGNATURE_INVALID`, `BANKID_NOT_BOUND_TO_REQUEST`, `BANKID_OCSP_REQUIRED`, `OCSP_RESPONDER_NOT_ISSUED_BY_CA`, `OCSP_RESPONDER_EKU_MISSING`, `OCSP_RESPONDER_CHAIN_INVALID`, `RECEIPT_KEY_MISMATCH`, `YUBICO_CAPABILITIES_MISSING`, and the vendor codes introduced in 1.3.0). Exception messages from parsing failures are concatenated into those strings, so a deployer exposing this API to untrusted callers should treat the `errors` list as diagnostic output and decide separately how much of it to forward. Internal stack traces are logged via SLF4J, not returned. *(1.8.0)* Until 1.7.0 one input left this path: a BankID signature or a Securosys attestation whose elements were nested some 7 000 deep (49 kB) ended in a `StackOverflowError`, which the `catch (Exception)` around the parsing does not catch, before the caller was examined. Both parsers now refuse elements nested deeper than 64 (`jdk.xml.maxElementDepth`, which JDK 21 leaves unlimited), and the refusal is a structured one (`BankIdServiceInternalsTest.aDeeplyNestedSignatureIsRefusedNotAStackOverflow`, `SecurosysVerifierStrictReadingTest.aDeeplyNestedAttestationIsRefusedNotAStackOverflow`).

### Residual risks

- **Masked PNR is still partially identifying.** YYMMDD is recoverable and narrows the Swedish population materially. Sufficient for operational logs; not sufficient for general-purpose data sharing.
- **Callers controlling logging levels.** A caller who sets `logging.level.eu.gillstrom.hsm=DEBUG` may capture verbose internal state. This is a deliberate trade-off for operational debuggability. Until 1.6.0 the shipped `application.yaml` set DEBUG itself; it now sets INFO, so DEBUG is the operator's choice as this paragraph assumed.

---

## Denial of service

### Assets at risk

- **Availability of the verifier.** A malformed input that consumes excessive CPU, memory, or file descriptors would starve legitimate requests.
- **Availability of the BankID / OCSP paths.** Similar concerns.

### Attack vectors

1. **Billion laughs / XML bomb.** Addressed by XXE mitigations above — DOCTYPE is rejected.
2. **Very large attestation blob.** An attacker submits a multi-megabyte blob full of certificates to exhaust CPU during PKIX validation.
3. **Malformed certificate forcing slow path in `CertificateFactory`.**
4. **OCSP with many `SingleResp` entries forcing linear scan.**

### Mitigations

- **XXE protections** (see Tampering).
- **PKIX path length limits** — `PKIXParameters` default `maxPathLength` is enforced.
- **Structural OCSP parsing** — iterating `BasicOCSPResp.getResponses()` is bounded by the response size; an entry matches on its serial number and its issuer name and key hashes (since 1.6.0; before, on the serial number only).
- **Request size limit** *(1.6.0)* — `RequestSizeLimitFilter` caps request bodies at `swish.limits.max-http-request-size` (1 MB by default) and headers at 8 KB.
- **No `Runtime.exec`, no `ObjectInputStream`**. The library has no deserialisation surface.

### Residual risks

- **Request size** *(closed in 1.6.0)*. This section said callers inherit "reasonable" Spring Boot body limits of about 2 MB. Spring Boot bounds form-encoded and multipart bodies only, not JSON, so a request of any size was read in full (a 30 MB body was accepted). `RequestSizeLimitFilter` now bounds it.
- **Caller authentication** *(binding added in 1.6.0)*. In Swish the certificate API is called with a transport certificate, mTLS with the company's Swish number (123…) or the technical supplier's number (987…). Authenticating the certificate (chain to the Swish CA, validity) is the TLS layer's job: the deployment sets `server.ssl.client-auth=need` with the Swish CA in the trust store, which this repository does not ship. Until 1.6.0 the service did not look at the certificate, so any holder of a valid transport certificate could submit a request for another company; the request was then refused only if the BankID payload, the signatory check or the attestation did not fit. `CallerPolicy` now binds the caller to the request: a 123 certificate must carry the request's Swish number (CN) and organisation number (O), a 987 certificate the organisation number of the BankID relying party (O). No certificate, or any other number, is refused. `swish.caller-binding=off` disables the check for local runs without mTLS and is logged at `WARN`.
- **Rate limiting per caller** *(1.9.0; none until 1.8.0)*. `CallerRateLimitFilter` answers a caller's requests beyond `swish.limits.rate.capacity` (60) in `swish.limits.rate.period-seconds` (60) with 429, before anything else runs. The caller is the client certificate of the TLS connection, or without one the peer address; no request header is read for it. It bounds what one caller can ask for, not what many addresses can together: a flood from many addresses is the network's to stop, and behind a proxy that ends TLS every caller shares the proxy's address and one budget.

---

## Elevation of privilege

### Assets at risk

- **Authorisation to have a signing certificate issued.** An unauthorised party must not be able to cause the issuance of a signing certificate for an identity they do not control.
- **Authorisation to assert HSM origin.** A SIGNING certificate must only issue when valid attestation is present.

### Attack vectors

1. Client submits a TRANSPORT certificate request and omits attestation, expecting a TRANSPORT path that bypasses HSM checks — but later presents the resulting certificate as if it were a SIGNING certificate (historical weakness: `requiresHsmAttestation()` was a client-driven heuristic).
2. Client submits a SIGNING request without attestation, attempting to get the certificate issued and fall back to "attestation added later".
3. `verifySignatoryRights` unconditionally returns `true` (historical weakness), letting anyone authorise issuance for anyone.
4. BankID-authenticated user tries to authorise issuance for a different organisation number than their mandate covers.

### Mitigations

- **Server-enforced certificate type.** `CertificateRequest.certificateType` is a required field. The server rejects SIGNING-without-attestation and TRANSPORT-with-attestation. Clients cannot flip type by omission. A TRANSPORT certificate is issued without a gatekeeper and is reported under its own stage, `ISSUED_TRANSPORT_NOT_SUPERVISED` (until 1.6.0 it was reported as `VERIFIED_ISSUED_AND_CONFIRMED`). Getswish does not technically separate transport from signing certificates (gatekeeper `README.md`, Problem 1), so a TRANSPORT certificate can be presented for payment signing; that is refused at settlement, where gatekeeper accepts only certificates registered through a verified issuance.
- **Pluggable `SignatoryRightsVerifier`.** The placeholder `verifySignatoryRights` is removed. Default is `FailClosedSignatoryRightsVerifier` which returns UNKNOWN on every query; the `AttestationService` hard-fails every request on UNKNOWN or UNAUTHORISED. Until 1.6.0 this applied to SIGNING only: a TRANSPORT request without confirmed signatory rights was issued with a warning, so with the default verifier any BankID holder could obtain a TRANSPORT certificate for any organisation.
- **`MockAgreementRegistrySignatoryRightsVerifier`** provides the integration-shape reference for a real adapter; activation requires explicit `swish.signatory-rights.mode=mock-registry` opt-in.
- **BankID authentication** *(claim corrected and code changed v1.4.0)* — `BankIdService.verify()` with XML-DSig verification establishes that a specific personal number, holding a specific BankID certificate, signed the payload. Until v1.4.0 that was all it established: this document said the step "binds the authorisation act", but nothing compared the signed payload against the request being authorised, so a signature legitimately collected for one certificate request could be presented with another request carrying a different CSR. The binding now exists as a mechanism: `usrNonVisibleData` must carry the mandate `hsm-mandate:v1;org=<organisationNumber>;swish=<swishNumber>;count=<N>` (until 1.6.0 the CSR-bound `hsm-csr:v1;org=…;swish=…;csr-sha256=<hex>`), which travels inside the signed `bankIdSignedData` element and is therefore covered by the XML-DSig Reference. `AttestationService` reads it and rejects a missing mandate, or one for another organisation or Swish number, with `BANKID_NOT_BOUND_TO_REQUEST`. `AttestationService` forwards the authenticated identity to the signatory-rights verifier.
- **CSR proof of possession** *(v1.4.0)* — the PKCS#10 request's own signature is verified under the public key the request carries (`CSR_SIGNATURE_INVALID` on failure). Without it, a requester could have a certificate issued for a public key whose private half belongs to someone else, and the attestation checks would still pass because they compare the attestation against the submitted key.
- **Structural OCSP cross-check** *(v1.4.0: now mandatory)* — establishes that the BankID certificate was valid at authorisation time. The OCSP response is required (`BANKID_OCSP_REQUIRED`), and the responder certificate must be verified under the public key of the CA that issued the user certificate — taken from the PKIX-validated path, not from the caller's chain — carry EKU `id-kp-OCSPSigning`, and be within its validity period. Matching the responder's issuer DN as a string is not sufficient: a DN is attacker-choosable, so a self-issued responder certificate with a copied issuer DN passes a string comparison.

### Residual risks

- **Real `SignatoryRightsVerifier` is out of scope.** A production deployer must wire in a Swish / Bolagsverket-backed implementation. Until then every request hard-fails, SIGNING and TRANSPORT alike, which is the correct conservative posture.
- **Compromised BankID issuance at the RA layer.** Out of scope for this library.
- **XML-DSig trust anchors for BankID.** The BankID roots that `BankIdService` anchors are pinned as PEM constants in its source; the test root is trusted only when `swish.bankid.allow-test-root=true`. Rotating anchors requires a deployer action.

---

## Supervisory loop integrity

### Assets at risk

- **Coupling between local verification and supervisory authorisation.** The four-phase flow (`verifyAndIssue`) is sound only if Phase 2 (gatekeeper.verify) is reached on every issuance, and Phase 4 (gatekeeper.confirm) is reached on every successful issuance.
- **Audit-record completeness.** A `Stage` enum value of `ISSUED_BUT_GATEKEEPER_CONFIRM_FAILED` (the gatekeeper did not answer) or `ISSUED_BUT_CONFIRM_NOT_CLOSED` (it answered, and the answer does not close the loop) represents a state where a certificate was created but the supervisory closure could not be recorded. The financial entity must treat both as anomalous states rather than normal completions. Since 1.8.0 the response of either stage identifies the certificate (serial number, issuer, issuance id) and does not contain it, and a confirmation that was received is kept with its signature and signing certificate, so the record can be verified again (`IssuanceResponseTest`).

### Attack vectors

1. The gatekeeper is unreachable, mis-configured, or returns malformed responses. A naive client could fall back to issuing without a receipt — silently degrading the supervisory guarantee.
2. The gatekeeper signs a verify-step receipt, but the confirm step fails (for example: the issuer-CA bundle on the gatekeeper side does not yet trust the issuing CA, or the public key the issuer used does not match the verify-step approval). A naive client could leave the certificate in the wild without any registry entry that links it back.
3. A confirm response is forged or intercepted — e.g. a man-in-the-middle returns a fabricated `loopClosed=true` envelope.
4. Replay of an old confirm response against a newly minted certificate.

### Mitigations

- **Default `swish.gatekeeper.mode=fail-closed`.** `FailClosedGatekeeperClient.verify(...)` throws `GatekeeperException` rather than returning a permissive default. A deployer who has not configured a gatekeeper URL cannot accidentally issue certificates without supervisory approval.
- **`Stage` enum on `IssuanceResponse`** — the post-issuance failure state `ISSUED_BUT_GATEKEEPER_CONFIRM_FAILED` is named explicitly. The financial entity's incident-response runbook (out of code scope but flagged here) decides whether to revoke the issued certificate or to retry the confirm. The response of that stage does not hand the certificate to the caller (1.8.0).
- **Confirm response checked against the verify step** *(claim corrected and code changed v1.4.0; heading corrected v1.5.0; since 1.6.0 the confirm response is also signed and its signature verified, see below)*. The gatekeeper compares the public-key fingerprint of the submitted certificate against the one approved in Phase 2, and the gatekeeper-side issuer-CA validator (`IssuerCaValidator`) rejects certificates that do not chain to a trusted issuer CA. This document claimed that "the local verifier additionally checks the `verificationId` returned in the confirm matches the one carried by the verify step" — until v1.4.0 it did not: any confirm response that did not throw produced stage `VERIFIED_ISSUED_AND_CONFIRMED`, including one with a foreign `verificationId`, `loopClosed=false`, or an `ANOMALY_*` registry status. The check now exists: the confirm must echo the verify-step `verificationId`, report `loopClosed=true` and end in `VERIFIED_AND_ISSUED`, otherwise the outcome is the new stage `ISSUED_BUT_CONFIRM_NOT_CLOSED`.
- **Receipt bound to the requested key** *(v1.4.0)*. Verifying that a receipt is authentic says nothing about which key it approved. `AttestationService` compares `VerifyResponse.publicKeyFingerprint` against the CSR's public-key fingerprint before issuing, and rejects a mismatch with `RECEIPT_KEY_MISMATCH`. Both sides use the same canonical format (lowercase colon-hex SHA-256 over the SubjectPublicKeyInfo); the colon-free form in `GatekeeperKeyRegistry.fingerprintHex` is a local registry key and is not the wire format.
- **Receipt bound to the request** *(1.6.0)*. An authentic receipt for the right key could still be an old one, or one issued for another country, supplier or key purpose. `AttestationService` now requires the receipt's `verificationTimestamp` within 5 minutes of now, the country code, supplier identifier, key purpose and HSM vendor this request sent, and key properties consistent with compliance (generated on device, not exportable, chain valid, key matching the attestation); otherwise `REJECTED_RECEIPT_MISMATCH`. The receipt signature algorithm follows `swish.gatekeeper.signature-algorithm`, matching the gatekeeper's `gatekeeper.signing.algorithm`; until 1.6.0 only SHA256withRSA was accepted.
- **HTTPS / mTLS in production** *(corrected 1.6.0)*. `HttpGatekeeperClient` refuses an `http://` URL at start-up unless `swish.gatekeeper.allow-insecure-http=true`. Its trust store and the FE's mTLS client certificate come from the Spring Boot SSL bundle named by `swish.gatekeeper.ssl-bundle`, or from the JVM defaults when that is empty. This document said mTLS was "configured at the Spring Boot client side"; the client is the JDK `HttpClient`, which no Spring setting reached, so until 1.6.0 only the JVM-global `javax.net.ssl` properties could configure it.

### Residual risks

- **Confirm response** *(v1.5.0; closed in 1.6.0)*. Until 1.6.0 the confirm *response* carried no signature, so an attacker able to terminate the TLS channel could return a fabricated `loopClosed=true` envelope that echoed the right `verificationId`, and the local checks detected a foreign or anomalous response but not a forged one. From 1.6.0 the gatekeeper signs the response with the receipt key over `ConfirmationCanonicalizer`'s `c1` form, `AttestationService` verifies it against `swish.gatekeeper.trusted-keys` exactly as it verifies the receipt, requires `publicKeyMatch=true`, and requires the confirmed `actualPublicKeyFingerprint` to be this request's CSR key. A response failing any of these is `ISSUED_BUT_CONFIRM_NOT_CLOSED`.
- **Behaviour during partial-network outages.** A confirm-step failure that is purely transport-level (TCP reset, gateway 5xx) is indistinguishable at the client side from a substantive rejection. The deployer's runbook must default to revocation in any non-deterministic case.

---

## Receipt forgery

### Assets at risk

- **Trust the financial entity places in an `VerifyResponse`.** A receipt that the entity accepts as authoritative becomes the basis on which a signing certificate is then issued — both the issuance act and any subsequent supervisory inquiry rely on the receipt being genuine.
- **Trust the financial entity places in a confirm response.** Symmetrically.

### Attack vectors

1. An attacker produces a fabricated `VerifyResponse` with `compliant=true` and a valid-looking signature that does not chain to any registered gatekeeper key.
2. An attacker produces a receipt signed by a previously-trusted-but-now-retired gatekeeper key, hoping the financial entity has not yet rotated its trust registry.
3. An attacker tampers with a single field of an authentic receipt (e.g. flips `compliant=false` to `true`) and re-signs with a self-controlled key.
4. An attacker substitutes the canonicalisation logic at the financial-entity-side library boundary so that a different byte sequence is signed than the one verified.

### Mitigations

- **Local digest match.** The financial entity computes the canonical byte representation of the receipt locally (`ReceiptCanonicalizer.canonicalize(...)`) and compares against the receipt's signed bytes. The byte-format is locked by `WireFormatGoldenBytesTest` to a hardcoded golden literal that is identical in the gatekeeper repo. A code-level desynchronisation between the two repos breaks the test on both sides simultaneously.
- **Trusted-key registry.** `GatekeeperKeyRegistry` is populated from `swish.gatekeeper.trusted-keys` — a list of PEM-encoded gatekeeper certificates explicitly trusted by the financial entity. `ReceiptVerifier.verify(receipt)` resolves the certificate carried in the receipt against the registry by SHA-256 fingerprint; a receipt signed by a key outside the registry is rejected.
- **No blind acceptance.** Without both a successful local digest match and a successful registry-key lookup, `ReceiptVerifier.verify(...)` returns `false` and `AttestationService.verifyAndIssue` halts at Phase 2.
- **Constant-time comparisons** for fingerprints — `MessageDigest.isEqual(...)`.

### Residual risks

- **Trust-registry hygiene.** The financial entity must keep `swish.gatekeeper.trusted-keys` up to date with the gatekeeper's published key directory (`GET /v1/gatekeeper/keys`). Stale trust stores either reject legitimate receipts (operational-only impact) or, more dangerously, continue to trust a retired key past its retirement date.
- **Compromised registry contents.** If an attacker can write to the `swish.gatekeeper.trusted-keys` configuration source (Spring Cloud Config, secrets store, etc.), they can register an attacker-controlled key as trusted. This is an operational-environment concern outside the code; standard secrets-management hygiene applies.

---

## Gatekeeper key compromise

### Assets at risk

- **Cryptographic basis for accepting any past or future gatekeeper receipt.** If the operating NCA's gatekeeper signing key is compromised, an attacker can forge `VerifyResponse` envelopes that the financial entity's `ReceiptVerifier` would accept — until the trust registry is updated.

### Attack vectors

1. Theft of the gatekeeper's seal private key (operational compromise at the NCA side).
2. Cryptanalytic break of the signature algorithm.
3. Insider misuse at the NCA (a legitimate signer key is used to seal a receipt that the NCA's decision-making did not authorise).

### Mitigations

- **Retired keys in `GatekeeperKeyRegistry`** *(description corrected v1.5.0)*. The registry is a flat set of trusted certificates. It does not distinguish active from retired keys and does not compare a receipt's `verificationTimestamp` against a retirement date: every registered certificate is honoured for every receipt. Keeping a retired key verifiable for the DORA Article 28(6) 5-year retention window therefore means leaving it in `swish.gatekeeper.trusted-keys`, where it also remains valid for new receipts. After actual compromise — not retirement — the financial entity's incident response is to remove the compromised key from the registry, which leaves every receipt signed by it unverifiable regardless of date; that is the intended outcome, because the compromise window is generally not known.
- **Public key directory.** The gatekeeper exposes `GET /v1/gatekeeper/keys`, which returns the active and retired signing certificates with fingerprints. The financial entity's deployer can periodically reconcile its `swish.gatekeeper.trusted-keys` against this directory, and removes the compromised entry promptly when the NCA publishes a key-rotation notice.
- **Anchor publication.** The gatekeeper periodically publishes a signed audit-chain head via `GET /v1/gatekeeper/anchor`. A financial entity that retains anchor publications can detect retroactive log fabrication even after a key compromise — receipts signed by the compromised key but absent from the chain known at anchor time t0 are demonstrably forged.

### Residual risks

- **Pre-detection window.** Between the moment of compromise and the moment the NCA publishes a key-rotation notice, an attacker can mint plausible receipts. Standard PKI hygiene (HSM-protected seal key, multi-factor key-use authorisation, real-time alerting on signature counter mismatches) bounds the window.
- **Receipts already accepted.** Certificates that were already issued under a compromised receipt remain in operation until proactively revoked. The financial entity's revocation pipeline must be fast enough to catch this — out of code scope, but flagged here.
- **Cloud-anchored vs Yubico/Securosys-anchored receipts.** The placeholder cloud-HSM attestation trust anchor in this reference does not change the gatekeeper key compromise picture — the gatekeeper's own signing key is structurally separate from the trust anchors used to validate attestation chains.

---

## Summary of residual risks

| Category | Residual risk | Scope |
| -------- | ------------- | ----- |
| Spoofing | Vendor root CA or BankID CA compromise | Out of code scope; inherent to PKI |
| Spoofing | Clock skew | Mitigated operationally (HW baseline §3.1), not in code |
| Spoofing | FIPS-approved mode reported for YubiHSM 2 only, not certified | Reported as attested; requirement optional and off by default (1.7.0) |
| Spoofing | A pinned anchor that is not the manufacturer's | Every anchor confirmed against the manufacturer's own material; README lists the values and sources (1.7.0) |
| Spoofing | Trust anchor replaced through configuration | Form checked, fail-closed; WARN when it differs from the pinned anchor; no endpoint, start-up log only (1.7.0) |
| Tampering | OCSP response freshness enforcement | Closed in 1.6.0 (`swish.bankid.max-signature-age`) |
| Repudiation | Log tamper-evidence | Out of this repo; in gatekeeper or SIEM |
| Information disclosure | Masked PNR still partly identifying | Acceptable operational trade-off |
| DoS | Rate limiting | Per caller since 1.9.0 (60 a minute unless set); a flood from many addresses remains the network's to stop |
| Elevation | Real signatory-rights adapter not shipped | Explicit GAP; fail-closed default protects production |
| Supervisory loop | Confirm response signed since 1.6.0 and verified against the trusted gatekeeper keys | Deployer: mTLS to the gatekeeper |
| Supervisory loop | `ISSUED_BUT_GATEKEEPER_CONFIRM_FAILED` revocation policy | Deployer runbook responsibility |
| Receipt forgery | Stale `swish.gatekeeper.trusted-keys` configuration | Operational hygiene; reconcile periodically against `GET /v1/gatekeeper/keys` |
| Gatekeeper key | Pre-detection compromise window | Bounded by NCA's seal-key operational controls; out of code scope |
| Gatekeeper key | Already-issued certificates under a compromised receipt | Deployer revocation pipeline responsibility |

The **central claim** this code has to sustain for Article 1 and Article 2 is that verification is deterministic and independent of institutional trust. Every attack vector above either (a) is mitigated inside the library with the pinned-root + PKIX + XXE-protection construction, or (b) is an acknowledged residual risk that does not weaken the central claim — it delimits it. The fail-closed test suite (`[HSM]/src/test/java/.../TestPki`-based tests) is the mechanical falsification harness.
