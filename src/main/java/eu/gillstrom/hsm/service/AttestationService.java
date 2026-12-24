package eu.gillstrom.hsm.service;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import eu.gillstrom.hsm.gatekeeper.VerifyRequest;
import eu.gillstrom.hsm.gatekeeper.VerifyResponse;
import eu.gillstrom.hsm.gatekeeper.GatekeeperClient;
import eu.gillstrom.hsm.gatekeeper.GatekeeperException;
import eu.gillstrom.hsm.gatekeeper.IssuanceConfirmRequest;
import eu.gillstrom.hsm.gatekeeper.IssuanceConfirmResponse;
import eu.gillstrom.hsm.gatekeeper.ReceiptVerifier;
import eu.gillstrom.hsm.issuance.IssuanceClient;
import eu.gillstrom.hsm.issuance.IssuanceException;
import eu.gillstrom.hsm.issuance.IssuedCertificate;
import eu.gillstrom.hsm.model.CertificateRequest;
import eu.gillstrom.hsm.model.HsmVendor;
import eu.gillstrom.hsm.model.IssuanceResponse;
import eu.gillstrom.hsm.model.VerificationResponse;
import eu.gillstrom.hsm.model.VerificationResponse.CertificateType;
import eu.gillstrom.hsm.util.Csrs;
import eu.gillstrom.hsm.util.Fingerprints;
import eu.gillstrom.hsm.verification.AzureHsmVerifier;
import eu.gillstrom.hsm.verification.GoogleCloudHsmVerifier;
import eu.gillstrom.hsm.verification.MarvellHsmVerifier;
import eu.gillstrom.hsm.verification.ThalesLunaVerifier;
import eu.gillstrom.hsm.verification.Crypto4AVerifier;
import eu.gillstrom.hsm.verification.FortanixVerifier;
import eu.gillstrom.hsm.verification.NShieldVerifier;
import eu.gillstrom.hsm.verification.SecurosysVerifier;
import eu.gillstrom.hsm.verification.YubicoVerifier;

import java.io.StringWriter;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

@Service
public class AttestationService {

    private static final Logger log = LoggerFactory.getLogger(AttestationService.class);

    static {
        // The CSR proof-of-possession check below builds its content-verifier
        // provider with an explicit "BC" provider, so BouncyCastle must be a
        // registered JCA provider. Registering it here (idempotently) keeps the
        // requirement next to the code that depends on it rather than in
        // deployment documentation nobody reads.
        if (java.security.Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            java.security.Security.addProvider(new BouncyCastleProvider());
        }
    }

    private final BankIdService bankIdService;
    private final SecurosysVerifier securosysVerifier;
    private final YubicoVerifier yubicoVerifier;
    private final AzureHsmVerifier azureVerifier;
    private final GoogleCloudHsmVerifier googleVerifier;
    private final MarvellHsmVerifier marvellVerifier;
    private final ThalesLunaVerifier thalesVerifier;
    private final Crypto4AVerifier crypto4aVerifier;
    private final FortanixVerifier fortanixVerifier;
    private final NShieldVerifier nshieldVerifier;
    private final SignatoryRightsVerifier signatoryRightsVerifier;
    private final GatekeeperClient gatekeeperClient;
    private final ReceiptVerifier receiptVerifier;
    private final IssuanceClient issuanceClient;
    private final KeyPolicy keyPolicy;
    private final BankIdConsentPolicy consentPolicy;
    private final CallerPolicy callerPolicy;
    private final String gatekeeperCountryCode;

    public AttestationService(BankIdService bankIdService,
            SecurosysVerifier securosysVerifier,
            YubicoVerifier yubicoVerifier,
            AzureHsmVerifier azureVerifier,
            GoogleCloudHsmVerifier googleVerifier,
            MarvellHsmVerifier marvellVerifier,
            ThalesLunaVerifier thalesVerifier,
            Crypto4AVerifier crypto4aVerifier,
            FortanixVerifier fortanixVerifier,
            NShieldVerifier nshieldVerifier,
            SignatoryRightsVerifier signatoryRightsVerifier,
            GatekeeperClient gatekeeperClient,
            ReceiptVerifier receiptVerifier,
            IssuanceClient issuanceClient,
            KeyPolicy keyPolicy,
            BankIdConsentPolicy consentPolicy,
            CallerPolicy callerPolicy,
            @Value("${swish.gatekeeper.country-code:SE}") String gatekeeperCountryCode) {
        this.bankIdService = bankIdService;
        this.securosysVerifier = securosysVerifier;
        this.yubicoVerifier = yubicoVerifier;
        this.azureVerifier = azureVerifier;
        this.googleVerifier = googleVerifier;
        this.marvellVerifier = marvellVerifier;
        this.thalesVerifier = thalesVerifier;
        this.crypto4aVerifier = crypto4aVerifier;
        this.fortanixVerifier = fortanixVerifier;
        this.nshieldVerifier = nshieldVerifier;
        this.signatoryRightsVerifier = signatoryRightsVerifier;
        this.gatekeeperClient = gatekeeperClient;
        this.receiptVerifier = receiptVerifier;
        this.issuanceClient = issuanceClient;
        this.keyPolicy = keyPolicy;
        this.consentPolicy = consentPolicy;
        this.callerPolicy = callerPolicy;
        this.gatekeeperCountryCode = gatekeeperCountryCode;
    }

    /**
     * Four-phase supervisory issuance flow for SIGNING certificates:
     * <ol>
     *   <li><b>Local verification</b> — CSR / BankID / signatory rights /
     *       HSM-attestation re-checked locally. Required by DORA Article 6(10)
     *       which makes the financial entity fully responsible for the
     *       verification of compliance regardless of any external witness.</li>
     *   <li><b>Gatekeeper verify</b> — POST the canonical evidence to the
     *       operating NCA's gatekeeper (acting under EBA mandate Regulation
     *       (EU) No 1093/2010 Articles 17(6) and 29) and receive a
     *       cryptographically signed verification receipt. The receipt's
     *       signature is then verified locally against the trusted gatekeeper
     *       certificate registry — the financial entity does not blindly
     *       accept any signed receipt.</li>
     *   <li><b>Issuance</b> — only on a verified receipt; the issued
     *       certificate carries the gatekeeper's {@code verificationId} as an
     *       audit binding.</li>
     *   <li><b>Gatekeeper confirm</b> — POST the issued certificate (or a
     *       non-issuance notice) back to the gatekeeper so it can confirm
     *       that the public key in the issued certificate matches the one
     *       it approved at verify-time, closing the supervisory loop.</li>
     * </ol>
     *
     * <p>For TRANSPORT requests no gatekeeper step is required — the
     * certificate type is not subject to HSM-attestation control — so
     * gatekeeper.verify and gatekeeper.confirm are bypassed and issuance
     * proceeds directly.
     */
    public IssuanceResponse verifyAndIssue(CertificateRequest request) {
        return verifyAndIssue(request, null);
    }

    /**
     * @param caller the transport certificate the request was made with (mTLS),
     *               or null; checked by {@link CallerPolicy}
     */
    public IssuanceResponse verifyAndIssue(CertificateRequest request, X509Certificate caller) {
        // Phase 1: local verification.
        VerificationResponse local = verify(request, caller);
        if (!local.isValid()) {
            return IssuanceResponse.rejectedLocal(local);
        }

        // TRANSPORT: not subject to HSM-attestation supervision; skip gatekeeper.
        // Reported under its own stage so that an issuance no gatekeeper took
        // part in is never counted as a supervised, confirmed one. A TRANSPORT
        // certificate used to sign a payment is refused at settlement, where
        // only gatekeeper-registered certificates are accepted.
        if (local.getCertificateType() != CertificateType.SIGNING) {
            if (!bankIdService.consume(request.getBankIdSignatureResponse(), local.getBankIdSignatureTime(),
                    mandateCount(local))) {
                return IssuanceResponse.rejectedBankIdAlreadyUsed(local, null);
            }
            try {
                IssuedCertificate cert = issuanceClient.issue(request, null);
                return IssuanceResponse.issuedTransportNotSupervised(local, cert);
            } catch (IssuanceException e) {
                log.warn("Issuance failed for TRANSPORT request: {}", e.getMessage());
                return IssuanceResponse.rejectedIssuance(local, null, nonIssuanceReason(e.getMessage()));
            }
        }

        // Phase 2: gatekeeper verify.
        VerifyRequest verifyRequest = buildVerifyRequest(request, local, gatekeeperCountryCode, caller);
        VerifyResponse verifyReceipt;
        try {
            verifyReceipt = gatekeeperClient.verify(verifyRequest);
        } catch (GatekeeperException e) {
            log.warn("Gatekeeper verify call failed: {}", e.getMessage());
            return IssuanceResponse.rejectedGatekeeperVerify(local, e.getMessage());
        }

        if (verifyReceipt == null || !verifyReceipt.isCompliant()) {
            log.warn("Gatekeeper returned compliant=false (verificationId={}, errors={})",
                    verifyReceipt == null ? null : verifyReceipt.getVerificationId(),
                    verifyReceipt == null ? null : verifyReceipt.getErrors());
            return IssuanceResponse.rejectedNotCompliant(local, verifyReceipt);
        }

        if (!receiptVerifier.verify(verifyReceipt)) {
            log.warn("Gatekeeper verify-step receipt failed signature verification "
                    + "(verificationId={})", verifyReceipt.getVerificationId());
            return IssuanceResponse.rejectedReceiptInvalid(local, verifyReceipt);
        }

        // The receipt is authentic — but authenticity says nothing about which
        // key it approved. A genuine receipt issued for some other request
        // would otherwise authorise issuance for this CSR. Compare the
        // gatekeeper's approved public-key fingerprint against the CSR's.
        if (!Fingerprints.equal(verifyReceipt.getPublicKeyFingerprint(),
                local.getCsrPublicKeyFingerprint())) {
            log.warn("Gatekeeper receipt approves a different public key than the CSR carries "
                    + "(verificationId={}, receipt={}, csr={})",
                    verifyReceipt.getVerificationId(),
                    verifyReceipt.getPublicKeyFingerprint(),
                    local.getCsrPublicKeyFingerprint());
            return IssuanceResponse.rejectedReceiptKeyMismatch(local, verifyReceipt,
                    "RECEIPT_KEY_MISMATCH: the gatekeeper receipt approves public key "
                            + verifyReceipt.getPublicKeyFingerprint()
                            + " but this request carries " + local.getCsrPublicKeyFingerprint());
        }

        // An authentic receipt for this key is still not necessarily a receipt
        // for this request: it has to be current and carry back what this
        // request sent.
        String receiptMismatch = receiptMismatch(verifyReceipt, verifyRequest, java.time.Instant.now());
        if (receiptMismatch != null) {
            log.warn("Gatekeeper receipt does not match this request (verificationId={}): {}",
                    verifyReceipt.getVerificationId(), receiptMismatch);
            return IssuanceResponse.rejectedReceiptMismatch(local, verifyReceipt,
                    "RECEIPT_MISMATCH: " + receiptMismatch);
        }

        // The BankID signature authorises as many issuances as its mandate
        // states. One is consumed only now, so that a gatekeeper failure above
        // does not use it up; a request beyond the count that got this far is
        // refused, and its gatekeeper verification closed as not issued.
        if (!bankIdService.consume(request.getBankIdSignatureResponse(), local.getBankIdSignatureTime(),
                    mandateCount(local))) {
            safeConfirmNonIssuance(verifyReceipt, "BANKID_SIGNATURE_ALREADY_USED", request);
            return IssuanceResponse.rejectedBankIdAlreadyUsed(local, verifyReceipt);
        }

        // Phase 3: issuance.
        IssuedCertificate cert;
        try {
            cert = issuanceClient.issue(request, verifyReceipt.getVerificationId());
        } catch (IssuanceException e) {
            log.warn("Issuance failed after successful gatekeeper verify "
                    + "(verificationId={}): {}",
                    verifyReceipt.getVerificationId(), e.getMessage());
            // Best-effort: notify gatekeeper that we did NOT issue, so its
            // registry can move into VERIFIED_NOT_ISSUED rather than dangling.
            // The same reason goes to the gatekeeper and to the caller. A
            // failure without a message made the answer below fail with a
            // NullPointerException until 1.8.0, after the gatekeeper had
            // been told.
            String reason = nonIssuanceReason(e.getMessage());
            safeConfirmNonIssuance(verifyReceipt, reason, request);
            return IssuanceResponse.rejectedIssuance(local, verifyReceipt, reason);
        }

        // Phase 4: gatekeeper confirm.
        IssuanceConfirmRequest confirmRequest = buildConfirmRequest(verifyReceipt, cert, request);
        IssuanceConfirmResponse confirmResponse;
        try {
            confirmResponse = gatekeeperClient.confirm(confirmRequest);
        } catch (GatekeeperException e) {
            // Anomalous — certificate is issued but the loop is open.
            log.warn("Gatekeeper confirm failed AFTER issuance (verificationId={}, "
                    + "issuanceId={}): {} — operators must follow up to close the loop",
                    verifyReceipt.getVerificationId(), cert.issuanceId(), e.getMessage());
            return IssuanceResponse.issuedButConfirmFailed(local, verifyReceipt, cert, e.getMessage());
        }

        // A confirm response that arrives without exception is not by itself a
        // closed loop. It has to be the confirm for this verification, and it
        // has to say the registry reached the non-anomalous issued state.
        String confirmAnomaly = confirmAnomaly(verifyReceipt, confirmResponse,
                local.getCsrPublicKeyFingerprint());
        if (confirmAnomaly != null) {
            log.warn("Gatekeeper confirm did not close the supervisory loop "
                    + "(verificationId={}, issuanceId={}): {}",
                    verifyReceipt.getVerificationId(), cert.issuanceId(), confirmAnomaly);
            return IssuanceResponse.issuedButConfirmNotClosed(
                    local, verifyReceipt, cert, confirmResponse, confirmAnomaly);
        }

        return IssuanceResponse.issuedAndConfirmed(local, verifyReceipt, cert, confirmResponse);
    }

    /**
     * @return {@code null} if the confirm response closes the supervisory loop
     *         for this verification; otherwise a description of why it does
     *         not. Anything other than {@code null} must prevent the
     *         {@code VERIFIED_ISSUED_AND_CONFIRMED} stage: the certificate
     *         exists but the registry entry that legitimises it does not.
     */
    private String confirmAnomaly(VerifyResponse verifyReceipt,
            IssuanceConfirmResponse confirmResponse, String csrFingerprint) {
        if (confirmResponse == null) {
            return "gatekeeper returned no confirm response";
        }
        // The response must be signed by a trusted gatekeeper key, exactly as
        // the receipt is. Unsigned, anyone able to answer the confirm call
        // could report the loop as closed.
        if (!receiptVerifier.verifyConfirmation(confirmResponse)) {
            return "confirm response signature did not verify against a trusted gatekeeper key";
        }
        String expectedId = verifyReceipt.getVerificationId();
        String actualId = confirmResponse.getVerificationId();
        if (expectedId == null || actualId == null || !expectedId.equals(actualId)) {
            return "confirm response carries verificationId " + actualId
                    + " but the verify-step receipt carries " + expectedId;
        }
        IssuanceConfirmResponse.RegistryStatus status = confirmResponse.getRegistryStatus();
        if (status == null) {
            return "confirm response carries no registryStatus";
        }
        if (status != IssuanceConfirmResponse.RegistryStatus.VERIFIED_AND_ISSUED) {
            return "gatekeeper approval registry ended in " + status
                    + " rather than VERIFIED_AND_ISSUED"
                    + (confirmResponse.getAnomalies() == null || confirmResponse.getAnomalies().isEmpty()
                            ? ""
                            : " (" + String.join("; ", confirmResponse.getAnomalies()) + ")");
        }
        if (!confirmResponse.isLoopClosed()) {
            return "gatekeeper reported loopClosed=false";
        }
        // For an issued certificate the match must be stated, and the key the
        // gatekeeper read from the certificate must be the key of this CSR.
        if (!Boolean.TRUE.equals(confirmResponse.getPublicKeyMatch())) {
            return "gatekeeper did not report publicKeyMatch=true for the issued certificate (got "
                    + confirmResponse.getPublicKeyMatch() + ")";
        }
        if (!Fingerprints.equal(confirmResponse.getActualPublicKeyFingerprint(), csrFingerprint)) {
            return "gatekeeper confirmed public key " + confirmResponse.getActualPublicKeyFingerprint()
                    + " but this request carries " + csrFingerprint;
        }
        return null;
    }

    /**
     * Build the gatekeeper verify request from the customer-facing
     * {@link CertificateRequest}. The wire format submits the attested
     * <em>public key</em> rather than the CSR, with the customer (organisation
     * and Swish numbers) and, when a technical supplier called, the supplier
     * (organisation number and 987 number from its transport certificate).
     * The BankID material and the subject DN are not sent.
     */
    /** How old, or how far ahead, a gatekeeper receipt may be when it arrives. */
    static final java.time.Duration RECEIPT_MAX_SKEW = java.time.Duration.ofMinutes(5);

    /**
     * Null when the receipt was issued within {@link #RECEIPT_MAX_SKEW} of
     * {@code now}, echoes the country, customer, supplier, key purpose and HSM vendor
     * this request sent, and reports key properties consistent with
     * compliance; otherwise what does not match.
     */
    static String receiptMismatch(VerifyResponse receipt, VerifyRequest sent, java.time.Instant now) {
        java.time.Instant at = receipt.getVerificationTimestamp();
        if (at == null) {
            return "the receipt has no verificationTimestamp";
        }
        if (at.isBefore(now.minus(RECEIPT_MAX_SKEW)) || at.isAfter(now.plus(RECEIPT_MAX_SKEW))) {
            return "verificationTimestamp " + at + " is more than " + RECEIPT_MAX_SKEW + " from now";
        }
        if (!equalsIgnoreCase(receipt.getCountryCode(), sent.getCountryCode())) {
            return "countryCode " + receipt.getCountryCode() + " is not " + sent.getCountryCode();
        }
        String[][] parties = {
            {"customerOrganisationNumber", receipt.getCustomerOrganisationNumber(), sent.getCustomerOrganisationNumber()},
            {"customerSwishNumber", receipt.getCustomerSwishNumber(), sent.getCustomerSwishNumber()},
            {"supplierIdentifier", receipt.getSupplierIdentifier(), sent.getSupplierIdentifier()},
            {"supplierNumber", receipt.getSupplierNumber(), sent.getSupplierNumber()}};
        for (String[] p : parties) {
            if (!java.util.Objects.equals(p[1], p[2])) {
                return p[0] + " " + p[1] + " is not " + p[2];
            }
        }
        if (!java.util.Objects.equals(receipt.getKeyPurpose(), sent.getKeyPurpose())) {
            return "keyPurpose " + receipt.getKeyPurpose() + " is not " + sent.getKeyPurpose();
        }
        // gatekeeper reports the vendor's name ("Yubico"), its mock the token ("YUBICO").
        String vendorName = vendorName(sent.getHsmVendor());
        if (!equalsIgnoreCase(receipt.getHsmVendor(), sent.getHsmVendor())
                && !equalsIgnoreCase(receipt.getHsmVendor(), vendorName)) {
            return "hsmVendor " + receipt.getHsmVendor() + " is not " + sent.getHsmVendor();
        }
        VerifyResponse.KeyProperties k = receipt.getKeyProperties();
        if (k == null || !k.isGeneratedOnDevice() || k.isExportable() || !k.isAttestationChainValid()
                || !k.isPublicKeyMatchesAttestation()) {
            return "keyProperties " + k + " contradict compliance";
        }
        return null;
    }

    private static boolean equalsIgnoreCase(String a, String b) {
        return a != null && a.equalsIgnoreCase(b);
    }

    private static String vendorName(String token) {
        try {
            return HsmVendor.valueOf(token.toUpperCase(java.util.Locale.ROOT)).getVendorName();
        } catch (Exception e) {
            return null;
        }
    }

    /** @param local the result of {@link #verify}, which is never null */
    private static VerifyRequest buildVerifyRequest(CertificateRequest request,
            VerificationResponse local, String countryCode, X509Certificate caller) {
        try {
            PublicKey pk = parseCsrPublicKey(request.getCsr());
            String publicKeyPem = toPublicKeyPem(pk);
            // The technical supplier is whoever called with a 987 transport
            // certificate (CallerPolicy has checked it is the BankID relying
            // party). A customer that calls with its own 123 certificate has
            // no technical supplier, and the supplier fields stay empty.
            java.util.Optional<CallerPolicy.Supplier> supplier = CallerPolicy.supplierOf(caller);
            String supplierName = supplier.isPresent()
                    && CallerPolicy.sameOrganisationNumber(local.getBankIdRelyingPartyOrgNumber(),
                            supplier.get().organisationNumber())
                    ? local.getBankIdRelyingPartyName() : null;
            return VerifyRequest.builder()
                    .publicKey(publicKeyPem)
                    .hsmVendor(request.getHsmVendor())
                    .attestationData(request.getAttestationData())
                    .attestationSignature(request.getAttestationSignature())
                    .attestationCertChain(request.getAttestationCertChain())
                    .customerOrganisationNumber(request.getOrganisationNumber())
                    .customerSwishNumber(request.getSwishNumber())
                    .supplierIdentifier(supplier.map(CallerPolicy.Supplier::organisationNumber).orElse(null))
                    .supplierNumber(supplier.map(CallerPolicy.Supplier::number).orElse(null))
                    .supplierName(supplierName)
                    .keyPurpose("Swish " + local.getCertificateType())
                    .countryCode(countryCode)
                    .build();
        } catch (Exception e) {
            // CSR has already been parsed once locally, so this should not fire;
            // wrap in GatekeeperException so the caller gets a structured error.
            throw new GatekeeperException(
                    "Unable to extract attested public key from CSR for gatekeeper verify: "
                            + e.getMessage(), e);
        }
    }

    private static IssuanceConfirmRequest buildConfirmRequest(VerifyResponse verifyReceipt,
            IssuedCertificate cert, CertificateRequest request) {
        return IssuanceConfirmRequest.builder()
                .verificationId(verifyReceipt.getVerificationId())
                // Echo the gatekeeper's nonce back so it can verify this
                // confirm corresponds to the original verify call. Step-7
                // replay binding — without this, the gatekeeper rejects
                // the confirm with HTTP 400.
                .confirmationNonce(verifyReceipt.getConfirmationNonce())
                .issued(true)
                .signingCertificatePem(cert.certificatePem())
                .timestamp(DateTimeFormatter.ISO_INSTANT.format(java.time.Instant.now()))
                .nonIssuanceReason(null)
                .swishNumber(request.getSwishNumber())
                .organisationNumber(request.getOrganisationNumber())
                .build();
    }

    /**
     * Best-effort non-issuance notice — used after issuance fails locally so
     * the gatekeeper registry doesn't dangle. Failures here are swallowed at
     * WARN level: by the time we get here, the local issuance has already
     * failed and we want the original failure (not a secondary confirm error)
     * surfaced to the caller.
     */
    private void safeConfirmNonIssuance(VerifyResponse verifyReceipt, String reason,
            CertificateRequest request) {
        try {
            IssuanceConfirmRequest confirmRequest = IssuanceConfirmRequest.builder()
                    .verificationId(verifyReceipt.getVerificationId())
                    .confirmationNonce(verifyReceipt.getConfirmationNonce())
                    .issued(false)
                    .signingCertificatePem(null)
                    .timestamp(DateTimeFormatter.ISO_INSTANT.format(java.time.Instant.now()))
                    .nonIssuanceReason(nonIssuanceReason(reason))
                    .swishNumber(request.getSwishNumber())
                    .organisationNumber(request.getOrganisationNumber())
                    .build();
            gatekeeperClient.confirm(confirmRequest);
        } catch (GatekeeperException e) {
            log.warn("Best-effort non-issuance confirm to gatekeeper also failed "
                    + "(verificationId={}): {}", verifyReceipt.getVerificationId(), e.getMessage());
        }
    }

    /** What stands in for a reason the failure did not give. */
    static final String NO_REASON_GIVEN = "ISSUANCE_FAILED";

    /** The longest reason sent: the gatekeeper accepts no more and stores it in its registry. */
    static final int MAX_REASON_LENGTH = 1024;

    /**
     * The reason sent with {@code issued=false}. The gatekeeper refuses a
     * confirmation of non-issuance without one (1.9.0), and the reason of a
     * failed issuance is an exception's message, which can be absent.
     */
    static String nonIssuanceReason(String reason) {
        if (reason == null || reason.isBlank()) {
            return NO_REASON_GIVEN;
        }
        return reason.substring(0, Math.min(reason.length(), MAX_REASON_LENGTH));
    }

    private static PublicKey parseCsrPublicKey(String csrPem) throws Exception {
        return Csrs.publicKey(csrPem);
    }

    /** The number of certificates the verified signature's mandate authorises (0 if none). */
    private static int mandateCount(VerificationResponse local) {
        return BankIdService.parseMandate(local.getBankIdUsrNonVisibleData())
                .map(BankIdService.Mandate::count).orElse(0);
    }

    private static String toPublicKeyPem(PublicKey publicKey) {
        StringWriter w = new StringWriter();
        w.append("-----BEGIN PUBLIC KEY-----\n");
        w.append(Base64.getMimeEncoder(64, "\n".getBytes())
                .encodeToString(publicKey.getEncoded()));
        w.append("\n-----END PUBLIC KEY-----\n");
        return w.toString();
    }

    /** As {@link #verify(CertificateRequest, X509Certificate)} for a request made without a transport certificate. */
    public VerificationResponse verify(CertificateRequest request) {
        return verify(request, null);
    }

    /**
     * @param caller the transport certificate the request was made with (mTLS),
     *               or null; checked by {@link CallerPolicy}
     */
    public VerificationResponse verify(CertificateRequest request, X509Certificate caller) {
        List<String> errors = new ArrayList<>();
        List<String> warnings = new ArrayList<>();

        // Server enforces certificate type rather than inferring it from the
        // presence of attestation fields. A SIGNING request MUST carry
        // attestation evidence; a TRANSPORT request MUST NOT. Mismatches are
        // treated as validation errors so the issuing rules cannot be flipped
        // by a client that forgets (or deliberately omits) attestation fields.
        CertificateType certType = request.getCertificateType();
        if (certType == null) {
            errors.add("certificateType is required (SIGNING or TRANSPORT)");
            return buildErrorResponse(errors, CertificateType.TRANSPORT);
        }
        boolean hasAttestation = request.hasAttestationEvidence();
        if (certType == CertificateType.SIGNING && !hasAttestation) {
            errors.add("SIGNING requests require HSM attestation evidence "
                    + "(attestationData and/or attestationCertChain)");
            return buildErrorResponse(errors, certType);
        }
        if (certType == CertificateType.TRANSPORT && hasAttestation) {
            errors.add("TRANSPORT requests must not carry HSM attestation data — "
                    + "submit a SIGNING request if attestation is required");
            return buildErrorResponse(errors, certType);
        }

        // Parse CSR
        PublicKey csrPublicKey;
        String keyAlgorithm;
        try {
            PKCS10CertificationRequest csr = parseCsr(request.getCsr());
            csrPublicKey = extractPublicKey(csr);
            keyAlgorithm = csrPublicKey.getAlgorithm();
            // Key and signature-algorithm policy. Without it a CSR with an
            // RSA-512 key, a weak curve or an MD5 signature was issued for.
            // It comes before the signature check below, which costs time in
            // proportion to the key: until 1.7.0 the order was the reverse, and
            // a 5.8 kB CSR with a 15 360-bit modulus, refused by the policy
            // anyway, cost about four seconds of CPU first.
            Optional<String> policyViolation = keyPolicy.violation(csr, csrPublicKey);
            if (policyViolation.isPresent()) {
                errors.add("KEY_POLICY_VIOLATION: " + policyViolation.get());
                return buildErrorResponse(errors, certType);
            }
            // Proof of possession. A PKCS#10 request is self-signed by the
            // private key belonging to the public key it carries; without
            // checking that signature, a requester can submit any public key —
            // including one whose private half belongs to somebody else, or one
            // lifted from an attestation captured elsewhere — and have a
            // certificate issued for it. Fail-closed: an unverifiable signature
            // ends the request here.
            if (!csrSignatureValid(csr)) {
                errors.add("CSR_SIGNATURE_INVALID: the CSR's own signature does not verify under "
                        + "the public key it carries — proof of possession failed");
                return buildErrorResponse(errors, certType);
            }
        } catch (Exception e) {
            errors.add("Invalid CSR: " + e.getMessage());
            return buildErrorResponse(errors, certType);
        }

        String csrFingerprint = fingerprint(csrPublicKey);

        // Verify BankID
        BankIdService.BankIdResult bankIdResult = bankIdService.verify(request.getBankIdSignatureResponse(),
                request.getBankIdOcspResponse());
        if (!bankIdResult.isValid()) {
            errors.add("BankID verification failed: " + bankIdResult.getError());
        }

        // Bind the authorisation act to this request. The BankID signature
        // proves that a person signed something; the mandate in
        // usrNonVisibleData says which organisation number and Swish number it
        // covers and how many certificates it authorises. The signature is
        // collected once for N calls and each CSR is created just before its own
        // call, so no CSR can be bound here; the count is consumed one issuance
        // at a time in verifyAndIssue.
        Optional<BankIdService.Mandate> mandate = BankIdService.parseMandate(bankIdResult.getUsrNonVisibleData());
        if (mandate.isEmpty() || !mandate.get().covers(request.getOrganisationNumber(), request.getSwishNumber())) {
            errors.add("BANKID_NOT_BOUND_TO_REQUEST: usrNonVisibleData in the BankID signature is "
                    + "missing or is not a mandate for this organisation number and Swish number "
                    + "(expected format " + BankIdService.BINDING_VERSION
                    + ";org=<organisationNumber>;swish=<swishNumber>;count=<1.." + BankIdService.MAX_MANDATE_COUNT + ">)");
        }

        // What the signatory saw, and who asked: the binding above sits in data
        // the signatory never sees, so the relying party and the visible text
        // are checked as well, and that the signatory signed rather than
        // identified (BankIdConsentPolicy).
        if (bankIdResult.isValid()) {
            errors.addAll(consentPolicy.violations(bankIdResult.getRelyingPartyOrgNumber(),
                    bankIdResult.getUsrVisibleData(), request.getOrganisationNumber(),
                    request.getSwishNumber(), mandate.map(BankIdService.Mandate::count).orElse(0)));
            errors.addAll(consentPolicy.signingActViolations(bankIdResult.getFuncId(),
                    bankIdResult.isNonRepudiationKey()));
        }

        // Who called: the transport certificate of the TLS connection must be
        // the company's own (123) or that of the technical supplier that is the
        // BankID relying party (987).
        errors.addAll(callerPolicy.violations(caller, request.getOrganisationNumber(),
                request.getSwishNumber(), bankIdResult.getRelyingPartyOrgNumber()));

        SignatoryRightsVerifier.Result signatoryResult = signatoryRightsVerifier.check(
                bankIdResult.getPersonalNumber(),
                request.getOrganisationNumber(),
                request.getSwishNumber());
        boolean authorizedSignatory = signatoryResult.isAuthorised();
        if (!authorizedSignatory) {
            // Fail-closed for every certificate type: any non-AUTHORISED outcome
            // (UNAUTHORISED or UNKNOWN) is a hard error. A TRANSPORT certificate
            // carries no HSM-attestation requirement, but it is still issued in
            // the organisation's name and gives access to the Swish API for its
            // Swish number, so it needs the same signatory authorisation.
            errors.add("Signatory rights not confirmed (status="
                    + signatoryResult.status() + "): "
                    + (signatoryResult.reason() != null ? signatoryResult.reason() : "no reason given"));
        }

        // HSM attestation
        String attestedFingerprint = null;
        String hsmVendor = null;
        String hsmModel = null;
        String hsmSerial = null;
        String keyOrigin = null;
        boolean keyExportable = true;
        boolean publicKeyMatch = false;
        boolean attestationChainValid = false;
        // What the attestation states about the HSM's firmware and FIPS mode. Only the
        // Yubico format carries it, and it counts only from a chain that
        // validated to the pinned root.
        String hsmFirmwareVersion = null;
        Integer hsmFipsIndicator = null;
        Boolean hsmFipsApprovedMode = null;

        if (certType == CertificateType.SIGNING) {
            HsmVendor vendor = detectVendor(request.getHsmVendor());
            if (vendor == null) {
                errors.add("hsmVendor is required for signing certificates");
            } else {
                hsmVendor = vendor.getVendorName();

                switch (vendor) {
                    case SECUROSYS -> {
                        var result = verifySecurosys(request, csrPublicKey);
                        publicKeyMatch = result.isPublicKeyMatch();
                        attestationChainValid = result.isChainValid();
                        hsmSerial = result.getHsmSerialNumber();
                        hsmModel = "Primus HSM";
                        if (result.getKeySize() != null) {
                            hsmModel += " (" + result.getAlgorithm() + " " + result.getKeySize() + ")";
                        }
                        keyOrigin = result.getKeyOrigin() != null ? result.getKeyOrigin() : "unverified";
                        keyExportable = result.isExtractable();
                        if (!result.isValid()) {
                            errors.addAll(result.getErrors());
                        }
                        if (result.isPublicKeyMatch()) {
                            attestedFingerprint = csrFingerprint;
                        }
                    }
                    case YUBICO -> {
                        var result = verifyYubico(request, csrPublicKey);
                        publicKeyMatch = result.isPublicKeyMatch();
                        attestationChainValid = result.isChainValid();
                        hsmSerial = result.getDeviceSerial();
                        hsmModel = "YubiHSM 2";
                        keyOrigin = result.getKeyOrigin();
                        keyExportable = result.isKeyExportable();
                        if (result.isChainValid()) {
                            hsmFirmwareVersion = result.getFirmware();
                            hsmFipsIndicator = result.getFipsIndicator();
                            hsmFipsApprovedMode = result.getFipsApprovedMode();
                        }
                        if (!result.isValid()) {
                            errors.addAll(result.getErrors());
                        }
                        if (result.isPublicKeyMatch()) {
                            attestedFingerprint = csrFingerprint;
                        }
                    }
                    case AZURE -> {
                        var result = verifyAzure(request, csrPublicKey);
                        publicKeyMatch = result.isPublicKeyMatch();
                        attestationChainValid = result.isChainValid();
                        hsmSerial = result.getHsmPool();
                        hsmModel = "Azure Managed HSM";
                        keyOrigin = result.getKeyOrigin();
                        keyExportable = result.isExportable();
                        if (!result.isValid()) {
                            errors.addAll(result.getErrors());
                        }
                        if (result.isPublicKeyMatch()) {
                            attestedFingerprint = csrFingerprint;
                        }
                    }
                    case GOOGLE -> {
                        var result = verifyGoogle(request, csrPublicKey);
                        publicKeyMatch = result.isPublicKeyMatch();
                        attestationChainValid = result.isChainValid();
                        hsmSerial = result.getKeyId();
                        hsmModel = "Google Cloud HSM";
                        if (result.getKeySize() > 0) {
                            hsmModel += " (" + result.getKeyType() + " " + result.getKeySize() + ")";
                        }
                        keyOrigin = result.getKeyOrigin();
                        keyExportable = result.isExtractable();
                        if (!result.isValid()) {
                            errors.addAll(result.getErrors());
                        }
                        if (result.isPublicKeyMatch()) {
                            attestedFingerprint = csrFingerprint;
                        }
                    }
                    case MARVELL -> {
                        var result = verifyMarvell(request, csrPublicKey);
                        publicKeyMatch = result.isPublicKeyMatch();
                        attestationChainValid = result.isChainValid();
                        hsmSerial = result.getPartitionSerial();
                        hsmModel = "Marvell LiquidSecurity";
                        keyOrigin = result.getKeyOrigin();
                        keyExportable = result.isExtractable();
                        if (!result.isValid()) {
                            errors.addAll(result.getErrors());
                        }
                        if (result.isPublicKeyMatch()) {
                            attestedFingerprint = csrFingerprint;
                        }
                    }
                    case THALES -> {
                        var result = verifyThales(request, csrPublicKey);
                        publicKeyMatch = result.isPublicKeyMatch();
                        attestationChainValid = result.isChainValid();
                        hsmSerial = result.getHsmSerial();
                        hsmModel = "Thales Luna";
                        keyOrigin = result.getKeyOrigin();
                        keyExportable = result.isExportable();
                        if (!result.isValid()) {
                            errors.addAll(result.getErrors());
                        }
                        if (result.isPublicKeyMatch()) {
                            attestedFingerprint = csrFingerprint;
                        }
                    }
                    case CRYPTO4A -> {
                        var result = verifyCrypto4A(request, csrPublicKey);
                        publicKeyMatch = result.isPublicKeyMatch();
                        attestationChainValid = result.isChainValid();
                        hsmSerial = result.getHsmSerial();
                        hsmModel = "Crypto4A QASM";
                        keyOrigin = result.getKeyOrigin();
                        keyExportable = result.isExportable();
                        if (!result.isValid()) {
                            errors.addAll(result.getErrors());
                        }
                        if (result.isPublicKeyMatch()) {
                            attestedFingerprint = csrFingerprint;
                        }
                    }
                    case FORTANIX -> {
                        var result = verifyFortanix(request, csrPublicKey);
                        publicKeyMatch = result.isPublicKeyMatch();
                        attestationChainValid = result.isChainValid();
                        hsmSerial = result.getKeyId();
                        hsmModel = "Fortanix DSM";
                        keyOrigin = result.getKeyOrigin();
                        keyExportable = result.isExportable();
                        if (!result.isValid()) {
                            errors.addAll(result.getErrors());
                        }
                        if (result.isPublicKeyMatch()) {
                            attestedFingerprint = csrFingerprint;
                        }
                    }
                    case ENTRUST -> {
                        var result = verifyNShield(request, csrPublicKey);
                        publicKeyMatch = result.isPublicKeyMatch();
                        attestationChainValid = result.isChainValid();
                        hsmSerial = result.getEsn();
                        hsmModel = "Entrust nShield";
                        keyOrigin = result.getKeyOrigin();
                        keyExportable = result.isExportable();
                        if (!result.isValid()) {
                            errors.addAll(result.getErrors());
                        }
                        if (result.isPublicKeyMatch()) {
                            attestedFingerprint = csrFingerprint;
                        }
                    }
                    default -> errors.add("Vendor " + vendor + " not yet implemented");
                }

                // FIPS-approved mode, when the key policy requires the
                // attestation to state it (swish.key-policy.require-fips-approved-mode).
                keyPolicy.fipsModeViolation(vendor, hsmFipsApprovedMode).ifPresent(errors::add);
            }
        }

        boolean valid = errors.isEmpty() && bankIdResult.isValid();
        if (certType == CertificateType.SIGNING) {
            valid = valid && publicKeyMatch && attestationChainValid;
        }

        return VerificationResponse.builder()
                .valid(valid)
                .certificateType(certType)
                .csrPublicKeyFingerprint(csrFingerprint)
                .csrPublicKeyAlgorithm(keyAlgorithm)
                .attestedPublicKeyFingerprint(attestedFingerprint)
                .hsmVendor(hsmVendor)
                .hsmModel(hsmModel)
                .hsmSerialNumber(hsmSerial)
                .hsmFirmwareVersion(hsmFirmwareVersion)
                .hsmFipsIndicator(hsmFipsIndicator)
                .hsmFipsApprovedMode(hsmFipsApprovedMode)
                .publicKeyMatch(publicKeyMatch)
                .attestationChainValid(attestationChainValid)
                .keyOrigin(keyOrigin)
                .keyExportable(keyExportable)
                .bankIdSignatureValid(bankIdResult.isValid())
                .bankIdCertificateChainValid(bankIdResult.isCertificateChainValid())
                .bankIdCertificateCount(bankIdResult.getCertificateCount())
                .bankIdPersonalNumber(maskPersonalNumber(bankIdResult.getPersonalNumber()))
                .bankIdName(bankIdResult.getName())
                .bankIdUsrVisibleData(bankIdResult.getUsrVisibleData())
                .bankIdUsrNonVisibleData(bankIdResult.getUsrNonVisibleData())
                .bankIdRelyingPartyName(bankIdResult.getRelyingPartyName())
                .bankIdRelyingPartyOrgNumber(bankIdResult.getRelyingPartyOrgNumber())
                .bankIdSignatureTime(bankIdResult.getSignatureTime())
                .organisationNumber(request.getOrganisationNumber())
                .swishNumber(request.getSwishNumber())
                .authorizedSignatory(authorizedSignatory)
                .errors(errors)
                .warnings(warnings)
                .build();
    }

    private SecurosysVerifier.SecurosysAttestationResult verifySecurosys(
            CertificateRequest request, PublicKey csrPublicKey) {

        if (request.getAttestationData() == null) {
            var result = new SecurosysVerifier.SecurosysAttestationResult();
            result.addError("attestationData (XML) is required for Securosys");
            return result;
        }
        if (request.getAttestationSignature() == null) {
            var result = new SecurosysVerifier.SecurosysAttestationResult();
            result.addError("attestationSignature is required for Securosys");
            return result;
        }
        if (request.getAttestationCertChain() == null || request.getAttestationCertChain().isEmpty()) {
            var result = new SecurosysVerifier.SecurosysAttestationResult();
            result.addError("attestationCertChain is required for Securosys");
            return result;
        }

        return securosysVerifier.verifySecurosysAttestation(
                request.getAttestationData(),
                request.getAttestationSignature(),
                request.getAttestationCertChain(),
                csrPublicKey);
    }

    private YubicoVerifier.YubicoAttestationResult verifyYubico(
            CertificateRequest request, PublicKey csrPublicKey) {

        if (request.getAttestationCertChain() == null || request.getAttestationCertChain().isEmpty()) {
            var result = new YubicoVerifier.YubicoAttestationResult();
            result.addError("attestationCertChain is required for Yubico");
            return result;
        }

        return yubicoVerifier.verifyYubicoAttestation(
                request.getAttestationCertChain(),
                csrPublicKey);
    }

    private AzureHsmVerifier.AzureAttestationResult verifyAzure(
            CertificateRequest request, PublicKey csrPublicKey) {

        if (request.getAttestationData() == null || request.getAttestationData().isBlank()) {
            var result = new AzureHsmVerifier.AzureAttestationResult();
            result.addError("attestationData (JSON from az keyvault key get-attestation) is required for Azure");
            return result;
        }

        return azureVerifier.verifyAzureAttestation(
                request.getAttestationData(),
                csrPublicKey);
    }

    private GoogleCloudHsmVerifier.GoogleAttestationResult verifyGoogle(
            CertificateRequest request, PublicKey csrPublicKey) {

        if (request.getAttestationData() == null || request.getAttestationData().isBlank()) {
            var result = new GoogleCloudHsmVerifier.GoogleAttestationResult();
            result.addError(
                    "attestationData (base64 of attestation.dat) is required for Google Cloud HSM");
            return result;
        }

        return googleVerifier.verifyGoogleAttestation(
                request.getAttestationData(),
                request.getAttestationCertChain(),
                csrPublicKey);
    }

    private MarvellHsmVerifier.MarvellAttestationResult verifyMarvell(
            CertificateRequest request, PublicKey csrPublicKey) {

        if (request.getAttestationData() == null || request.getAttestationData().isBlank()) {
            var result = new MarvellHsmVerifier.MarvellAttestationResult();
            result.addError("attestationData (base64 of attest.dat) is required for Marvell LiquidSecurity");
            return result;
        }

        return marvellVerifier.verifyMarvellAttestation(
                request.getAttestationData(),
                request.getAttestationCertChain(),
                csrPublicKey);
    }

    private ThalesLunaVerifier.ThalesLunaResult verifyThales(
            CertificateRequest request, PublicKey csrPublicKey) {

        if (request.getAttestationData() == null || request.getAttestationData().isBlank()) {
            var result = new ThalesLunaVerifier.ThalesLunaResult();
            result.addError("attestationData (base64 of the PKC from cmu getpkc) is required for Thales Luna");
            return result;
        }

        return thalesVerifier.verifyLunaAttestation(request.getAttestationData(), csrPublicKey);
    }

    private Crypto4AVerifier.Crypto4AResult verifyCrypto4A(
            CertificateRequest request, PublicKey csrPublicKey) {

        if (request.getAttestationData() == null || request.getAttestationData().isBlank()) {
            var result = new Crypto4AVerifier.Crypto4AResult();
            result.addError("attestationData (the QASM attestation message, base64 or PEM) is required for Crypto4A");
            return result;
        }

        return crypto4aVerifier.verifyCrypto4AAttestation(request.getAttestationData(), csrPublicKey);
    }

    private FortanixVerifier.FortanixResult verifyFortanix(
            CertificateRequest request, PublicKey csrPublicKey) {

        if (request.getAttestationData() == null || request.getAttestationData().isBlank()) {
            var result = new FortanixVerifier.FortanixResult();
            result.addError("attestationData (the DSM key attestation JSON) is required for Fortanix");
            return result;
        }

        return fortanixVerifier.verifyFortanixAttestation(request.getAttestationData(), csrPublicKey);
    }

    private NShieldVerifier.NShieldResult verifyNShield(
            CertificateRequest request, PublicKey csrPublicKey) {

        if (request.getAttestationData() == null || request.getAttestationData().isBlank()) {
            var result = new NShieldVerifier.NShieldResult();
            result.addError("attestationData (the nShield key attestation bundle JSON) is required for Entrust");
            return result;
        }

        return nshieldVerifier.verifyNShieldAttestation(request.getAttestationData(), csrPublicKey);
    }

    private HsmVendor detectVendor(String specified) {
        if (specified == null || specified.isBlank())
            return null;
        try {
            return HsmVendor.valueOf(specified.toUpperCase(java.util.Locale.ROOT));
        } catch (IllegalArgumentException e) {
            // Unknown vendor token — the caller rejects the request ("hsmVendor
            // is required for signing certificates"); no stack
            // trace is useful here, but a structured debug log helps operators
            // see what token clients are sending.
            log.debug("detectVendor: unknown HSM vendor token '{}'", specified);
            return null;
        }
    }

    private String maskPersonalNumber(String pnr) {
        if (pnr == null || pnr.length() < 12)
            return pnr;
        return pnr.substring(0, 8) + "****";
    }

    private PKCS10CertificationRequest parseCsr(String csrInput) throws Exception {
        return Csrs.parse(csrInput);
    }

    /**
     * Verify the CSR's own signature under the public key carried in the CSR
     * (PKCS#10 proof of possession, RFC 2986 §4.2).
     *
     * @return {@code true} only if the signature verifies; {@code false} on a
     *         bad signature and on any error while attempting the check —
     *         an unverifiable CSR is never accepted.
     */
    private boolean csrSignatureValid(PKCS10CertificationRequest csr) {
        try {
            return csr.isSignatureValid(new JcaContentVerifierProviderBuilder()
                    .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                    .build(csr.getSubjectPublicKeyInfo()));
        } catch (Exception e) {
            log.warn("CSR proof-of-possession check could not be completed: {}", e.getMessage());
            return false;
        }
    }

    private PublicKey extractPublicKey(PKCS10CertificationRequest csr) throws Exception {
        return Csrs.publicKey(csr);
    }

    /**
     * Canonical public-key fingerprint — lowercase colon-hex SHA-256 over the
     * SubjectPublicKeyInfo. Delegates to {@link Fingerprints}, which is the
     * single definition of the format that also travels on the gatekeeper wire
     * in {@code VerifyResponse.publicKeyFingerprint}.
     */
    private String fingerprint(PublicKey key) {
        return Fingerprints.ofPublicKey(key);
    }

    private VerificationResponse buildErrorResponse(List<String> errors, CertificateType type) {
        return VerificationResponse.builder()
                .valid(false)
                .certificateType(type)
                .errors(errors)
                .warnings(Collections.emptyList())
                .build();
    }
}
