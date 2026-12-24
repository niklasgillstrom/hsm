package eu.gillstrom.hsm.model;

import lombok.Builder;
import lombok.Data;
import eu.gillstrom.hsm.gatekeeper.VerifyResponse;
import eu.gillstrom.hsm.gatekeeper.IssuanceConfirmResponse;
import eu.gillstrom.hsm.issuance.IssuedCertificate;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.List;

/**
 * Outcome of {@code AttestationService.verifyAndIssue()}: pairs the local
 * verification result with the supervisory verify-step receipt, the issued
 * certificate, and the supervisory confirm-step response. The financial
 * entity should retain this whole structure as the audit record for the
 * issuance — it is the cryptographic and supervisory provenance trail
 * required to demonstrate compliance with DORA Regulation (EU) 2022/2554
 * Article 6(10).
 *
 * <p>The {@link Stage} enum records which phase produced the final outcome
 * so that operators can route per-stage failures to different escalation
 * paths (a failed gatekeeper.verify is a supervisory issue; a failed
 * gatekeeper.confirm is a recoverable anomaly because the certificate is
 * already issued).
 */
@Data
@Builder
public class IssuanceResponse {

    /** Phase that produced the final outcome. */
    public enum Stage {
        /**
         * Happy path: local verification, gatekeeper verify, issuance, and
         * gatekeeper confirm all succeeded. The supervisory loop is closed.
         */
        VERIFIED_ISSUED_AND_CONFIRMED,
        /**
         * A TRANSPORT certificate was issued after local verification (CSR,
         * BankID, signatory rights). TRANSPORT certificates are not subject to
         * HSM-attestation supervision, so no gatekeeper took part: there is no
         * verify-step receipt and no confirm. Kept apart from
         * {@link #VERIFIED_ISSUED_AND_CONFIRMED} so the two are never counted
         * together.
         */
        ISSUED_TRANSPORT_NOT_SUPERVISED,
        /** Local pre-checks (CSR / BankID / signatory rights / attestation) failed. */
        REJECTED_LOCAL_VERIFICATION,
        /**
         * Everything verified, but the BankID signature's mandate had already
         * been used for as many issuances as it states; nothing was issued.
         */
        REJECTED_BANKID_ALREADY_USED,
        /** Gatekeeper verify call could not be completed (transport, configuration). */
        REJECTED_GATEKEEPER_VERIFY_FAILED,
        /** Gatekeeper verify completed but returned {@code compliant=false}. */
        REJECTED_GATEKEEPER_NOT_COMPLIANT,
        /**
         * Gatekeeper verify returned a receipt whose signature did not verify
         * under any trusted gatekeeper key in the local registry.
         */
        REJECTED_GATEKEEPER_RECEIPT_INVALID,
        /**
         * Gatekeeper verify returned an authentic receipt, but the public key
         * it approved is not the public key in this request's CSR. An authentic
         * receipt for some other key is not an authorisation for this one.
         */
        REJECTED_RECEIPT_KEY_MISMATCH,
        /**
         * The receipt is authentic and approves this key, but is not a receipt
         * for this request: it is stale or from the future, names another
         * country, supplier, key purpose or HSM vendor, or its key properties
         * contradict compliance.
         */
        REJECTED_RECEIPT_MISMATCH,
        /** Issuance step failed after a successful gatekeeper verify. */
        REJECTED_ISSUANCE_FAILED,
        /**
         * Anomalous: certificate was issued but the gatekeeper confirm call
         * failed. The supervisory loop is open. Operators must follow up. The
         * certificate is named, not handed over: {@link #getCertificate()}
         * carries no PEM in this stage.
         */
        ISSUED_BUT_GATEKEEPER_CONFIRM_FAILED,
        /**
         * Anomalous: certificate was issued and the gatekeeper answered the
         * confirm call, but the answer does not close the loop: a signature
         * that does not verify under a trusted gatekeeper key, a mismatched
         * {@code verificationId}, no or another registry status than
         * {@code VERIFIED_AND_ISSUED}, {@code loopClosed=false},
         * {@code publicKeyMatch} not true, or a confirmed public key other
         * than the issued certificate's. Distinguished from
         * {@link #ISSUED_BUT_GATEKEEPER_CONFIRM_FAILED} because here the
         * gatekeeper did respond: the supervisory record contradicts the
         * issuance rather than being absent. Here too
         * {@link #getCertificate()} carries no PEM.
         */
        ISSUED_BUT_CONFIRM_NOT_CLOSED
    }

    private Stage stage;
    private boolean issued;

    private VerificationResponse verification;

    /** Present once a gatekeeper verify-step receipt has been obtained. */
    private VerifyResponseSummary verifyReceipt;

    /** Present once a gatekeeper confirm response has been obtained. */
    private IssuanceConfirmResponseSummary confirmResponse;

    /**
     * Present only if {@code issued == true}. In the two anomalous stages
     * ({@link Stage#ISSUED_BUT_GATEKEEPER_CONFIRM_FAILED},
     * {@link Stage#ISSUED_BUT_CONFIRM_NOT_CLOSED}) it identifies the
     * certificate (serial number, issuer, issuance id) without carrying it.
     */
    private IssuedCertificateSummary certificate;

    private List<String> errors;

    /**
     * Closes the error of the two anomalous stages. Until 1.7.0 both carried
     * the certificate, PEM and all, to the caller with HTTP 200, while
     * INTEGRATION_GUIDE.md says a certificate whose confirm has not closed the
     * loop must not be delivered. Until 1.8.0 the text also said that the
     * certificate "is revoked if it cannot be"; nothing in this service
     * revokes a certificate, so the text now says who has to.
     */
    static final String WITHHELD = "The certificate is not included in this response: it must not be "
            + "delivered before the loop is closed. Nothing revokes it by itself: if the loop cannot be closed, "
            + "the operator has to have it revoked at the issuer.";

    public static IssuanceResponse rejectedLocal(VerificationResponse v) {
        return IssuanceResponse.builder()
                .stage(Stage.REJECTED_LOCAL_VERIFICATION)
                .issued(false)
                .verification(v)
                .errors(v.getErrors())
                .build();
    }

    public static IssuanceResponse rejectedBankIdAlreadyUsed(VerificationResponse v, VerifyResponse receipt) {
        return IssuanceResponse.builder()
                .stage(Stage.REJECTED_BANKID_ALREADY_USED)
                .issued(false)
                .verification(v)
                .verifyReceipt(receipt == null ? null : VerifyResponseSummary.from(receipt))
                .errors(List.of("BANKID_SIGNATURE_ALREADY_USED: this BankID signature has already been "
                        + "used for an issuance; a new signature is required"))
                .build();
    }

    public static IssuanceResponse rejectedGatekeeperVerify(VerificationResponse v, String reason) {
        return IssuanceResponse.builder()
                .stage(Stage.REJECTED_GATEKEEPER_VERIFY_FAILED)
                .issued(false)
                .verification(v)
                .errors(List.of(reason))
                .build();
    }

    public static IssuanceResponse rejectedNotCompliant(VerificationResponse v, VerifyResponse receipt) {
        return IssuanceResponse.builder()
                .stage(Stage.REJECTED_GATEKEEPER_NOT_COMPLIANT)
                .issued(false)
                .verification(v)
                .verifyReceipt(VerifyResponseSummary.from(receipt))
                .errors(receipt == null || receipt.getErrors() == null
                        ? List.of("gatekeeper returned compliant=false")
                        : receipt.getErrors())
                .build();
    }

    public static IssuanceResponse rejectedReceiptInvalid(VerificationResponse v, VerifyResponse receipt) {
        return IssuanceResponse.builder()
                .stage(Stage.REJECTED_GATEKEEPER_RECEIPT_INVALID)
                .issued(false)
                .verification(v)
                .verifyReceipt(VerifyResponseSummary.from(receipt))
                .errors(List.of(
                        "Gatekeeper verify-step receipt did not verify against any trusted "
                                + "gatekeeper certificate in the local registry"))
                .build();
    }

    public static IssuanceResponse rejectedReceiptKeyMismatch(VerificationResponse v,
            VerifyResponse receipt, String reason) {
        return IssuanceResponse.builder()
                .stage(Stage.REJECTED_RECEIPT_KEY_MISMATCH)
                .issued(false)
                .verification(v)
                .verifyReceipt(VerifyResponseSummary.from(receipt))
                .errors(List.of(reason))
                .build();
    }

    public static IssuanceResponse rejectedReceiptMismatch(VerificationResponse v,
            VerifyResponse receipt, String reason) {
        return IssuanceResponse.builder()
                .stage(Stage.REJECTED_RECEIPT_MISMATCH)
                .issued(false)
                .verification(v)
                .verifyReceipt(VerifyResponseSummary.from(receipt))
                .errors(List.of(reason))
                .build();
    }

    public static IssuanceResponse rejectedIssuance(VerificationResponse v,
            VerifyResponse receipt, String reason) {
        return IssuanceResponse.builder()
                .stage(Stage.REJECTED_ISSUANCE_FAILED)
                .issued(false)
                .verification(v)
                .verifyReceipt(receipt == null ? null : VerifyResponseSummary.from(receipt))
                .errors(List.of(reason))
                .build();
    }

    public static IssuanceResponse issuedButConfirmFailed(VerificationResponse v,
            VerifyResponse receipt, IssuedCertificate cert, String reason) {
        return IssuanceResponse.builder()
                .stage(Stage.ISSUED_BUT_GATEKEEPER_CONFIRM_FAILED)
                .issued(true)
                .verification(v)
                .verifyReceipt(VerifyResponseSummary.from(receipt))
                .certificate(IssuedCertificateSummary.withheld(cert))
                .errors(List.of(
                        "Certificate issued but gatekeeper confirm call failed: " + reason
                                + ". The supervisory loop is open; follow up with the operating NCA. "
                                + WITHHELD))
                .build();
    }

    public static IssuanceResponse issuedButConfirmNotClosed(VerificationResponse v,
            VerifyResponse receipt, IssuedCertificate cert,
            IssuanceConfirmResponse confirm, String reason) {
        return IssuanceResponse.builder()
                .stage(Stage.ISSUED_BUT_CONFIRM_NOT_CLOSED)
                .issued(true)
                .verification(v)
                .verifyReceipt(VerifyResponseSummary.from(receipt))
                .confirmResponse(IssuanceConfirmResponseSummary.from(confirm))
                .certificate(IssuedCertificateSummary.withheld(cert))
                .errors(List.of(
                        "Certificate issued but the gatekeeper confirm did not close the "
                                + "supervisory loop: " + reason
                                + ". Treat as an anomaly; follow up with the operating NCA. "
                                + WITHHELD))
                .build();
    }

    public static IssuanceResponse issuedAndConfirmed(VerificationResponse v,
            VerifyResponse receipt, IssuedCertificate cert, IssuanceConfirmResponse confirm) {
        return IssuanceResponse.builder()
                .stage(Stage.VERIFIED_ISSUED_AND_CONFIRMED)
                .issued(true)
                .verification(v)
                .verifyReceipt(VerifyResponseSummary.from(receipt))
                .confirmResponse(IssuanceConfirmResponseSummary.from(confirm))
                .certificate(IssuedCertificateSummary.from(cert))
                .errors(List.of())
                .build();
    }

    public static IssuanceResponse issuedTransportNotSupervised(VerificationResponse v,
            IssuedCertificate cert) {
        return IssuanceResponse.builder()
                .stage(Stage.ISSUED_TRANSPORT_NOT_SUPERVISED)
                .issued(true)
                .verification(v)
                .certificate(IssuedCertificateSummary.from(cert))
                .errors(List.of())
                .build();
    }

    /**
     * Audit-friendly view of the gatekeeper verify-step receipt — carries
     * the full set of decision-relevant fields plus the base64 signature so
     * a downstream auditor can re-run signature verification independently.
     */
    @Data
    @Builder
    public static class VerifyResponseSummary {
        private String verificationId;
        /** Signed field (third in the canonical form); needed to re-verify the receipt. */
        private String confirmationNonce;
        private boolean compliant;
        private Instant verificationTimestamp;
        private String publicKeyFingerprint;
        private String publicKeyAlgorithm;
        private String hsmVendor;
        private String hsmModel;
        private String hsmSerialNumber;
        private String customerOrganisationNumber;
        private String customerSwishNumber;
        private String supplierIdentifier;
        private String supplierNumber;
        private String supplierName;
        private String keyPurpose;
        private String countryCode;
        /**
         * Whether the receipt carried key properties at all. The canonical form
         * renders an absent object as empty fields, not as {@code false}, so the
         * flattened booleans below cannot express absence on their own.
         */
        private boolean keyPropertiesPresent;
        private boolean generatedOnDevice;
        private boolean exportable;
        private boolean attestationChainValid;
        private boolean publicKeyMatchesAttestation;
        /** Whether the receipt carried a DORA mapping at all; see {@link #keyPropertiesPresent}. */
        private boolean doraCompliancePresent;
        private boolean article5_2b;
        private boolean article6_10;
        private boolean article9_3c;
        private boolean article9_3d;
        private boolean article9_4d;
        private boolean article28_1a;
        private String doraSummary;
        private String signatureBase64;
        private String signingCertificatePem;
        private List<String> errors;
        private List<String> warnings;

        public static VerifyResponseSummary from(VerifyResponse r) {
            if (r == null) {
                return null;
            }
            VerifyResponse.KeyProperties kp = r.getKeyProperties();
            VerifyResponse.DoraCompliance dc = r.getDoraCompliance();
            return VerifyResponseSummary.builder()
                    .verificationId(r.getVerificationId())
                    .confirmationNonce(r.getConfirmationNonce())
                    .compliant(r.isCompliant())
                    .verificationTimestamp(r.getVerificationTimestamp())
                    .publicKeyFingerprint(r.getPublicKeyFingerprint())
                    .publicKeyAlgorithm(r.getPublicKeyAlgorithm())
                    .hsmVendor(r.getHsmVendor())
                    .hsmModel(r.getHsmModel())
                    .hsmSerialNumber(r.getHsmSerialNumber())
                    .customerOrganisationNumber(r.getCustomerOrganisationNumber())
                    .customerSwishNumber(r.getCustomerSwishNumber())
                    .supplierIdentifier(r.getSupplierIdentifier())
                    .supplierNumber(r.getSupplierNumber())
                    .supplierName(r.getSupplierName())
                    .keyPurpose(r.getKeyPurpose())
                    .countryCode(r.getCountryCode())
                    .keyPropertiesPresent(kp != null)
                    .doraCompliancePresent(dc != null)
                    .generatedOnDevice(kp != null && kp.isGeneratedOnDevice())
                    .exportable(kp != null && kp.isExportable())
                    .attestationChainValid(kp != null && kp.isAttestationChainValid())
                    .publicKeyMatchesAttestation(kp != null && kp.isPublicKeyMatchesAttestation())
                    .article5_2b(dc != null && dc.isArticle5_2b())
                    .article6_10(dc != null && dc.isArticle6_10())
                    .article9_3c(dc != null && dc.isArticle9_3c())
                    .article9_3d(dc != null && dc.isArticle9_3d())
                    .article9_4d(dc != null && dc.isArticle9_4d())
                    .article28_1a(dc != null && dc.isArticle28_1a())
                    .doraSummary(dc == null ? null : dc.getSummary())
                    .signatureBase64(r.getSignature())
                    .signingCertificatePem(r.getSigningCertificate())
                    .errors(r.getErrors())
                    .warnings(r.getWarnings())
                    .build();
        }

        /**
         * Rebuild the receipt from this record, so that an auditor can run
         * {@link eu.gillstrom.hsm.gatekeeper.ReceiptVerifier#verify} on it
         * without access to the original wire response.
         */
        public VerifyResponse toVerifyResponse() {
            return VerifyResponse.builder()
                    .verificationId(verificationId)
                    .confirmationNonce(confirmationNonce)
                    .compliant(compliant)
                    .verificationTimestamp(verificationTimestamp)
                    .publicKeyFingerprint(publicKeyFingerprint)
                    .publicKeyAlgorithm(publicKeyAlgorithm)
                    .hsmVendor(hsmVendor)
                    .hsmModel(hsmModel)
                    .hsmSerialNumber(hsmSerialNumber)
                    .customerOrganisationNumber(customerOrganisationNumber)
                    .customerSwishNumber(customerSwishNumber)
                    .supplierIdentifier(supplierIdentifier)
                    .supplierNumber(supplierNumber)
                    .supplierName(supplierName)
                    .keyPurpose(keyPurpose)
                    .countryCode(countryCode)
                    .keyProperties(!keyPropertiesPresent ? null
                            : new VerifyResponse.KeyProperties(generatedOnDevice, exportable,
                                    attestationChainValid, publicKeyMatchesAttestation))
                    .doraCompliance(!doraCompliancePresent ? null
                            : new VerifyResponse.DoraCompliance(article5_2b, article6_10,
                                    article9_3c, article9_3d, article9_4d, article28_1a, doraSummary))
                    .signature(signatureBase64)
                    .signingCertificate(signingCertificatePem)
                    .errors(errors)
                    .warnings(warnings)
                    .build();
        }
    }

    /**
     * Audit-friendly view of the gatekeeper confirm-step response.
     */
    @Data
    @Builder
    public static class IssuanceConfirmResponseSummary {
        private String verificationId;
        private boolean loopClosed;
        private Boolean publicKeyMatch;
        private String expectedPublicKeyFingerprint;
        private String actualPublicKeyFingerprint;
        private IssuanceConfirmResponse.RegistryStatus registryStatus;
        private String processedTimestamp;
        private List<String> anomalies;
        /**
         * The gatekeeper's signature over the fields above and the certificate
         * it verifies under. Until 1.7.0 neither was kept, so the retained
         * record said the loop was closed without the means to show that the
         * gatekeeper had said so.
         */
        private String signatureBase64;
        private String signingCertificatePem;

        public static IssuanceConfirmResponseSummary from(IssuanceConfirmResponse r) {
            if (r == null) {
                return null;
            }
            return IssuanceConfirmResponseSummary.builder()
                    .verificationId(r.getVerificationId())
                    .loopClosed(r.isLoopClosed())
                    .publicKeyMatch(r.getPublicKeyMatch())
                    .expectedPublicKeyFingerprint(r.getExpectedPublicKeyFingerprint())
                    .actualPublicKeyFingerprint(r.getActualPublicKeyFingerprint())
                    .registryStatus(r.getRegistryStatus())
                    .processedTimestamp(r.getProcessedTimestamp())
                    .anomalies(r.getAnomalies())
                    .signatureBase64(r.getSignature())
                    .signingCertificatePem(r.getSigningCertificate())
                    .build();
        }

        /**
         * Rebuild the confirm response from this record, so that an auditor
         * can run
         * {@link eu.gillstrom.hsm.gatekeeper.ReceiptVerifier#verifyConfirmation}
         * on it without access to the original wire response.
         */
        public IssuanceConfirmResponse toConfirmResponse() {
            return IssuanceConfirmResponse.builder()
                    .verificationId(verificationId)
                    .loopClosed(loopClosed)
                    .publicKeyMatch(publicKeyMatch)
                    .expectedPublicKeyFingerprint(expectedPublicKeyFingerprint)
                    .actualPublicKeyFingerprint(actualPublicKeyFingerprint)
                    .registryStatus(registryStatus)
                    .processedTimestamp(processedTimestamp)
                    .anomalies(anomalies)
                    .signature(signatureBase64)
                    .signingCertificate(signingCertificatePem)
                    .build();
        }
    }

    @Data
    @Builder
    public static class IssuedCertificateSummary {
        /** The certificate; null when it is withheld ({@link #withheld}). */
        private String certificatePem;
        /**
         * The certificate's serial number in lower-case hexadecimal, read from
         * the PEM; null when the PEM is not a certificate. With
         * {@link #issuerDn} it names the certificate to the CA, which is what
         * a revocation needs when the certificate itself is withheld.
         */
        private String serialNumber;
        private String issuerDn;
        private String subjectDn;
        private Instant notBefore;
        private Instant notAfter;
        private String issuanceId;
        private String verifyReceiptId;

        public static IssuedCertificateSummary from(IssuedCertificate c) {
            if (c == null) {
                return null;
            }
            IssuedCertificateSummary summary = withheld(c);
            summary.setCertificatePem(c.certificatePem());
            return summary;
        }

        /** Everything that identifies the certificate, without the certificate. */
        public static IssuedCertificateSummary withheld(IssuedCertificate c) {
            if (c == null) {
                return null;
            }
            return IssuedCertificateSummary.builder()
                    .serialNumber(serialNumber(c.certificatePem()))
                    .issuerDn(c.issuerDn())
                    .subjectDn(c.subjectDn())
                    .notBefore(c.notBefore())
                    .notAfter(c.notAfter())
                    .issuanceId(c.issuanceId())
                    .verifyReceiptId(c.verifyReceiptId())
                    .build();
        }

        static String serialNumber(String certificatePem) {
            if (certificatePem == null) {
                return null;
            }
            try {
                X509Certificate certificate = (X509Certificate) CertificateFactory.getInstance("X.509")
                        .generateCertificate(new ByteArrayInputStream(
                                certificatePem.getBytes(StandardCharsets.US_ASCII)));
                return certificate.getSerialNumber().toString(16);
            } catch (CertificateException e) {
                return null;
            }
        }
    }
}
