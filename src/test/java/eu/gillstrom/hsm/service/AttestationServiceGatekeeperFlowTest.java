package eu.gillstrom.hsm.service;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import eu.gillstrom.hsm.gatekeeper.GatekeeperClient;
import eu.gillstrom.hsm.gatekeeper.GatekeeperKeyRegistry;
import eu.gillstrom.hsm.gatekeeper.IssuanceConfirmRequest;
import eu.gillstrom.hsm.gatekeeper.IssuanceConfirmResponse;
import eu.gillstrom.hsm.gatekeeper.MockGatekeeperClient;
import eu.gillstrom.hsm.gatekeeper.ReceiptVerifier;
import eu.gillstrom.hsm.gatekeeper.VerifyRequest;
import eu.gillstrom.hsm.gatekeeper.VerifyResponse;
import eu.gillstrom.hsm.issuance.MockIssuanceClient;
import eu.gillstrom.hsm.model.CertificateRequest;
import eu.gillstrom.hsm.model.IssuanceResponse;
import eu.gillstrom.hsm.model.VerificationResponse.CertificateType;
import eu.gillstrom.hsm.testsupport.BankIdFixture;
import eu.gillstrom.hsm.testsupport.TestPki;
import eu.gillstrom.hsm.util.Fingerprints;
import eu.gillstrom.hsm.verification.AzureHsmVerifier;
import eu.gillstrom.hsm.verification.GoogleCloudHsmVerifier;
import eu.gillstrom.hsm.verification.SecurosysVerifier;
import eu.gillstrom.hsm.verification.YubicoVerifier;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class AttestationServiceGatekeeperFlowTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Path YUBICO_REQUEST = Paths.get("examples/yubico/request.json");
    private static final String ORG = "5569743098";
    private static final String SWISH = "1231015932";

    /** The mandate text for this request's organisation, Swish number and count, as BankIdConsentPolicy requires it. */
    private static String mandateText(int count) {
        return "Fullmakt f\u00f6r Swish-certifikat\nOrganisationsnummer 5569743098, Swish-nummer 1231015932\n"
                + "H\u00f6gst " + count + " certifikat";
    }
    /** The fixture's BankID relying party (srvInfo serialNumber). */
    private static final BankIdConsentPolicy TEST_CONSENT_POLICY = new BankIdConsentPolicy("5566778899");

    private BankIdFixture fx;
    private GatekeeperKeyRegistry registry;
    private RecordingGatekeeperClient gatekeeper;
    private MockGatekeeperClient mock;
    private MockIssuanceClient issuance;

    static boolean yubicoFixturePresent() {
        return Files.exists(YUBICO_REQUEST);
    }

    @BeforeEach
    void setUp() throws Exception {
        fx = new BankIdFixture();
        registry = new GatekeeperKeyRegistry("");
        mock = new MockGatekeeperClient(registry);
        mock.init();
        gatekeeper = new RecordingGatekeeperClient(mock);
        issuance = new MockIssuanceClient();
        issuance.init();
    }

    @Test
    @EnabledIf("yubicoFixturePresent")
    void confirmCarriesTheIssuedCertificatePem() throws Exception {
        IssuanceResponse r = service("SE").verifyAndIssue(signingRequest());

        assertThat(r.getStage()).as("errors: %s", r.getErrors())
                .isEqualTo(IssuanceResponse.Stage.VERIFIED_ISSUED_AND_CONFIRMED);

        IssuanceConfirmRequest confirm = gatekeeper.lastConfirm;
        assertThat(confirm).isNotNull();
        assertThat(confirm.isIssued()).isTrue();
        assertThat(confirm.getSigningCertificatePem())
                .isNotBlank()
                .isEqualTo(r.getCertificate().getCertificatePem());

        X509Certificate sent = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(
                        confirm.getSigningCertificatePem().getBytes(StandardCharsets.UTF_8)));
        assertThat(sent.getIssuerX500Principal().getName()).isEqualTo(r.getCertificate().getIssuerDn());
        assertThat(Fingerprints.ofPublicKey(sent.getPublicKey()))
                .isEqualTo(r.getVerification().getCsrPublicKeyFingerprint());
    }

    @Test
    @EnabledIf("yubicoFixturePresent")
    void retainedReceiptReverifiesFromTheAuditRecord() throws Exception {
        IssuanceResponse r = service("SE").verifyAndIssue(signingRequest());

        assertThat(r.getStage()).as("errors: %s", r.getErrors())
                .isEqualTo(IssuanceResponse.Stage.VERIFIED_ISSUED_AND_CONFIRMED);
        VerifyResponse rebuilt = r.getVerifyReceipt().toVerifyResponse();
        assertThat(new ReceiptVerifier(registry).verify(rebuilt))
                .as("the audit record must carry every signed receipt field")
                .isTrue();
    }

    @Test
    @EnabledIf("yubicoFixturePresent")
    void retainedConfirmationReverifiesFromTheAuditRecord() throws Exception {
        IssuanceResponse r = service("SE").verifyAndIssue(signingRequest());

        assertThat(r.getStage()).as("errors: %s", r.getErrors())
                .isEqualTo(IssuanceResponse.Stage.VERIFIED_ISSUED_AND_CONFIRMED);
        assertThat(r.getConfirmResponse().getSignatureBase64()).isNotBlank();
        assertThat(new ReceiptVerifier(registry).verifyConfirmation(r.getConfirmResponse().toConfirmResponse()))
                .as("the audit record must carry the confirmation's signature and every field it covers")
                .isTrue();
    }

    /** The certificate of an open loop is named to the caller, not handed to it. */
    private void assertWithheld(IssuanceResponse r) throws Exception {
        X509Certificate issued = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(
                        gatekeeper.lastConfirm.getSigningCertificatePem().getBytes(StandardCharsets.UTF_8)));
        assertThat(r.isIssued()).isTrue();
        assertThat(r.getCertificate().getCertificatePem()).isNull();
        assertThat(r.getCertificate().getSerialNumber()).isEqualTo(issued.getSerialNumber().toString(16));
        assertThat(r.getCertificate().getIssuerDn()).isEqualTo(issued.getIssuerX500Principal().getName());
        assertThat(r.getErrors()).singleElement().asString()
                .endsWith("The certificate is not included in this response: it must not be delivered before "
                        + "the loop is closed. Nothing revokes it by itself: if the loop cannot be closed, the "
                        + "operator has to have it revoked at the issuer.");
    }

    @Test
    @EnabledIf("yubicoFixturePresent")
    void aCertificateWhoseConfirmCouldNotBeMadeIsNotHandedOver() throws Exception {
        gatekeeper.confirmOverride = req -> {
            throw new eu.gillstrom.hsm.gatekeeper.GatekeeperException("connection refused");
        };

        IssuanceResponse r = service("SE").verifyAndIssue(signingRequest());

        assertThat(r.getStage()).isEqualTo(IssuanceResponse.Stage.ISSUED_BUT_GATEKEEPER_CONFIRM_FAILED);
        assertWithheld(r);
    }

    @Test
    @EnabledIf("yubicoFixturePresent")
    void unsignedConfirmIsNotAClosedLoop() throws Exception {
        // Whoever can answer the confirm call returns a well-formed
        // loopClosed=true envelope without the gatekeeper's signature.
        gatekeeper.confirmOverride = req -> IssuanceConfirmResponse.builder()
                .verificationId(req.getVerificationId())
                .loopClosed(true)
                .publicKeyMatch(true)
                .actualPublicKeyFingerprint(gatekeeper.lastVerifiedFingerprint)
                .registryStatus(IssuanceConfirmResponse.RegistryStatus.VERIFIED_AND_ISSUED)
                .build();

        IssuanceResponse r = service("SE").verifyAndIssue(signingRequest());

        assertThat(r.getStage()).isEqualTo(IssuanceResponse.Stage.ISSUED_BUT_CONFIRM_NOT_CLOSED);
        assertThat(r.getErrors()).anyMatch(e -> e.contains("signature did not verify"));
        assertWithheld(r);
    }

    @Test
    @EnabledIf("yubicoFixturePresent")
    void signedConfirmForAnotherKeyIsNotAClosedLoop() throws Exception {
        // A genuinely signed confirm that names a different public key than
        // the CSR carries does not close this request's loop.
        gatekeeper.confirmOverride = req -> {
            IssuanceConfirmResponse c = mock.confirm(req);
            c.setActualPublicKeyFingerprint("00:11:22");
            resign(c);
            return c;
        };

        IssuanceResponse r = service("SE").verifyAndIssue(signingRequest());

        assertThat(r.getStage()).isEqualTo(IssuanceResponse.Stage.ISSUED_BUT_CONFIRM_NOT_CLOSED);
        assertThat(r.getErrors()).anyMatch(e -> e.contains("but this request carries"));
    }

    /** A genuinely signed receipt whose fields are changed before it is signed. */
    private void tamperedReceipt(java.util.function.Consumer<VerifyResponse> change) {
        gatekeeper.verifyOverride = r -> {
            change.accept(r);
            try {
                java.security.Signature sig = java.security.Signature.getInstance("SHA256withRSA");
                sig.initSign(mock.getKeyPair().getPrivate());
                sig.update(eu.gillstrom.hsm.gatekeeper.ReceiptCanonicalizer.canonicalize(r));
                r.setSignature(java.util.Base64.getEncoder().encodeToString(sig.sign()));
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
            return r;
        };
    }

    @Test
    @EnabledIf("yubicoFixturePresent")
    void receiptFieldsMustMatchTheRequest() throws Exception {
        java.util.Map<String, java.util.function.Consumer<VerifyResponse>> cases = new java.util.LinkedHashMap<>();
        cases.put("countryCode", r -> r.setCountryCode("NO"));
        cases.put("supplierIdentifier", r -> r.setSupplierIdentifier("5560000000"));
        cases.put("supplierNumber", r -> r.setSupplierNumber("9870000000"));
        cases.put("customerOrganisationNumber", r -> r.setCustomerOrganisationNumber("5560000000"));
        cases.put("customerSwishNumber", r -> r.setCustomerSwishNumber("1230000000"));
        cases.put("keyPurpose", r -> r.setKeyPurpose("Swish TRANSPORT"));
        cases.put("hsmVendor", r -> r.setHsmVendor("SECUROSYS"));
        cases.put("verificationTimestamp", r -> r.setVerificationTimestamp(java.time.Instant.now().minusSeconds(6 * 60)));
        cases.put("verificationTimestamp in the future", r -> r.setVerificationTimestamp(java.time.Instant.now().plusSeconds(6 * 60)));
        cases.put("no verificationTimestamp", r -> r.setVerificationTimestamp(null));
        cases.put("keyProperties", r -> r.setKeyProperties(null));
        cases.put("exportable", r -> r.getKeyProperties().setExportable(true));
        cases.put("generatedOnDevice", r -> r.getKeyProperties().setGeneratedOnDevice(false));
        cases.put("attestationChainValid", r -> r.getKeyProperties().setAttestationChainValid(false));
        cases.put("publicKeyMatchesAttestation", r -> r.getKeyProperties().setPublicKeyMatchesAttestation(false));
        for (var c : cases.entrySet()) {
            tamperedReceipt(c.getValue());
            IssuanceResponse r = service("SE").verifyAndIssue(signingRequest());
            assertThat(r.getStage()).as(c.getKey()).isEqualTo(IssuanceResponse.Stage.REJECTED_RECEIPT_MISMATCH);
            assertThat(r.isIssued()).as(c.getKey()).isFalse();
            assertThat(r.getErrors()).as(c.getKey()).singleElement().asString().startsWith("RECEIPT_MISMATCH");
        }
    }

    @Test
    @EnabledIf("yubicoFixturePresent")
    void theGatekeeperIsToldTheCustomerAndTheTechnicalSupplier() throws Exception {
        java.security.cert.X509Certificate supplier =
                eu.gillstrom.hsm.testsupport.TestPki.withSubject("C=SE, O=5566778899, CN=9871234567");

        IssuanceResponse r = service("SE").verifyAndIssue(signingRequest(), supplier);

        assertThat(r.getStage()).as("errors: %s", r.getErrors())
                .isEqualTo(IssuanceResponse.Stage.VERIFIED_ISSUED_AND_CONFIRMED);
        VerifyRequest sent = gatekeeper.lastVerify;
        assertThat(sent.getCustomerOrganisationNumber()).isEqualTo(ORG);
        assertThat(sent.getCustomerSwishNumber()).isEqualTo(SWISH);
        assertThat(sent.getSupplierIdentifier()).isEqualTo("5566778899");
        assertThat(sent.getSupplierNumber()).isEqualTo("9871234567");
        // The supplier is the BankID relying party (the fixture's srvInfo), so its name is known.
        assertThat(sent.getSupplierName()).isNotBlank().isEqualTo(r.getVerification().getBankIdRelyingPartyName());
        assertThat(r.getVerifyReceipt().getSupplierNumber()).isEqualTo("9871234567");
        assertThat(r.getVerifyReceipt().getCustomerSwishNumber()).isEqualTo(SWISH);
    }

    @Test
    @EnabledIf("yubicoFixturePresent")
    void aCustomerCallingItselfHasNoTechnicalSupplier() throws Exception {
        java.security.cert.X509Certificate own =
                eu.gillstrom.hsm.testsupport.TestPki.withSubject("C=SE, O=5569743098, CN=1231015932");

        IssuanceResponse r = service("SE").verifyAndIssue(signingRequest(), own);

        assertThat(r.isIssued()).as("errors: %s", r.getErrors()).isTrue();
        VerifyRequest sent = gatekeeper.lastVerify;
        assertThat(sent.getCustomerOrganisationNumber()).isEqualTo(ORG);
        assertThat(sent.getCustomerSwishNumber()).isEqualTo(SWISH);
        assertThat(sent.getSupplierIdentifier()).isNull();
        assertThat(sent.getSupplierNumber()).isNull();
        assertThat(sent.getSupplierName()).isNull();
    }

    @Test
    @EnabledIf("yubicoFixturePresent")
    void aSupplierThatIsNotTheRelyingPartyIsNotGivenItsName() throws Exception {
        // Possible only with caller binding off, as in this service: the name
        // belongs to the relying party, so it is not attached to another supplier.
        java.security.cert.X509Certificate other =
                eu.gillstrom.hsm.testsupport.TestPki.withSubject("C=SE, O=5561112223, CN=9871234567");

        service("SE").verifyAndIssue(signingRequest(), other);

        assertThat(gatekeeper.lastVerify.getSupplierIdentifier()).isEqualTo("5561112223");
        assertThat(gatekeeper.lastVerify.getSupplierName()).isNull();
    }

    @Test
    @EnabledIf("yubicoFixturePresent")
    void receiptWithinTheLimitsIsAccepted() throws Exception {
        java.util.List<java.util.function.Consumer<VerifyResponse>> cases = java.util.List.of(
                r -> r.setVerificationTimestamp(java.time.Instant.now().minusSeconds(4 * 60)),
                r -> r.setVerificationTimestamp(java.time.Instant.now().plusSeconds(4 * 60)),
                r -> r.setHsmVendor("Yubico"),
                r -> r.setCountryCode("se"));
        for (var c : cases) {
            tamperedReceipt(c);
            assertThat(service("SE").verifyAndIssue(signingRequest()).getStage())
                    .isEqualTo(IssuanceResponse.Stage.VERIFIED_ISSUED_AND_CONFIRMED);
        }
    }

    private void resign(IssuanceConfirmResponse c) {
        try {
            java.security.Signature sig = java.security.Signature.getInstance("SHA256withRSA");
            sig.initSign(mock.getKeyPair().getPrivate());
            sig.update(eu.gillstrom.hsm.gatekeeper.ConfirmationCanonicalizer.canonicalize(c));
            c.setSignature(java.util.Base64.getEncoder().encodeToString(sig.sign()));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    @EnabledIf("yubicoFixturePresent")
    void aOneCertificateMandateAuthorisesOneSigningIssuance() throws Exception {
        AttestationService service = service("SE");
        CertificateRequest request = signingRequest();
        assertThat(service.verifyAndIssue(request).getStage())
                .isEqualTo(IssuanceResponse.Stage.VERIFIED_ISSUED_AND_CONFIRMED);

        IssuanceResponse again = service.verifyAndIssue(request);

        assertThat(again.getStage()).isEqualTo(IssuanceResponse.Stage.REJECTED_BANKID_ALREADY_USED);
        assertThat(again.isIssued()).isFalse();
        assertThat(gatekeeper.lastConfirm.isIssued())
                .as("the second gatekeeper verification is closed as not issued").isFalse();
        assertThat(gatekeeper.lastConfirm.getVerificationId())
                .isEqualTo(again.getVerifyReceipt().getVerificationId());
    }

    @Test
    @EnabledIf("yubicoFixturePresent")
    void verifyRequestCarriesTheConfiguredCountryCode() throws Exception {
        IssuanceResponse r = service("NO").verifyAndIssue(signingRequest());

        assertThat(r.getStage()).as("errors: %s", r.getErrors())
                .isEqualTo(IssuanceResponse.Stage.VERIFIED_ISSUED_AND_CONFIRMED);
        assertThat(gatekeeper.lastVerify).isNotNull();
        assertThat(gatekeeper.lastVerify.getCountryCode()).isEqualTo("NO");
    }

    private AttestationService service(String countryCode) {
        return service(countryCode, issuance);
    }

    private AttestationService service(String countryCode, eu.gillstrom.hsm.issuance.IssuanceClient issuer) {
        return new AttestationService(
                new BankIdService(fx.anchors()),
                new SecurosysVerifier(),
                new YubicoVerifier(),
                new AzureHsmVerifier(),
                new GoogleCloudHsmVerifier(),
                new eu.gillstrom.hsm.verification.MarvellHsmVerifier(),
                new eu.gillstrom.hsm.verification.ThalesLunaVerifier(),
                new eu.gillstrom.hsm.verification.Crypto4AVerifier(),
                new eu.gillstrom.hsm.verification.FortanixVerifier(),
                new eu.gillstrom.hsm.verification.NShieldVerifier(),
                (personalNumber, organisationNumber, swishNumber) ->
                        SignatoryRightsVerifier.Result.authorised("test"),
                gatekeeper,
                new ReceiptVerifier(registry),
                issuer,
                KeyPolicy.defaults(),
                TEST_CONSENT_POLICY,
                CallerPolicy.off(),
                countryCode);
    }

    /**
     * The gatekeeper refuses a confirmation of non-issuance without a reason
     * (1.9.0), and the reason of a failed issuance is the failure's message,
     * which can be absent. Until 1.8.0 it was sent as it was.
     */
    @Test
    @EnabledIf("yubicoFixturePresent")
    void aFailedIssuanceIsConfirmedAsNotIssuedWithAReasonWhateverTheFailureSays() throws Exception {
        String[] messages = {null, "  ", "the CA is closed", "x".repeat(1025)};
        String[] sent = {"ISSUANCE_FAILED", "ISSUANCE_FAILED", "the CA is closed", "x".repeat(1024)};
        for (int i = 0; i < messages.length; i++) {
            String message = messages[i];
            setUp();
            IssuanceResponse r = service("SE", (request, verificationId) -> {
                throw new eu.gillstrom.hsm.issuance.IssuanceException(message);
            }).verifyAndIssue(signingRequest());

            assertThat(r.isIssued()).isFalse();
            assertThat(r.getStage()).isEqualTo(IssuanceResponse.Stage.REJECTED_ISSUANCE_FAILED);
            assertThat(r.getErrors()).as("the caller is given the same reason").containsExactly(sent[i]);
            assertThat(gatekeeper.lastConfirm.isIssued()).isFalse();
            assertThat(gatekeeper.lastConfirm.getNonIssuanceReason()).as("failure message %s", i).isEqualTo(sent[i]);
            assertThat(gatekeeper.lastConfirm.getSigningCertificatePem()).isNull();
        }
        assertThat(AttestationService.NO_REASON_GIVEN).isEqualTo("ISSUANCE_FAILED");
        assertThat(AttestationService.MAX_REASON_LENGTH).as("what the gatekeeper accepts").isEqualTo(1024);
        assertThat(AttestationService.nonIssuanceReason("y".repeat(1024))).hasSize(1024);
        assertThat(AttestationService.nonIssuanceReason("")).isEqualTo("ISSUANCE_FAILED");
    }

    /** The certificate the gatekeeper is given names the customer of the request (1.9.0). */
    @Test
    @EnabledIf("yubicoFixturePresent")
    void theConfirmedCertificateNamesTheCustomerOfTheRequest() throws Exception {
        IssuanceResponse r = service("SE").verifyAndIssue(signingRequest());

        assertThat(r.getStage()).isEqualTo(IssuanceResponse.Stage.VERIFIED_ISSUED_AND_CONFIRMED);
        X509Certificate confirmed = (X509Certificate) java.security.cert.CertificateFactory.getInstance("X.509")
                .generateCertificate(new java.io.ByteArrayInputStream(
                        gatekeeper.lastConfirm.getSigningCertificatePem().getBytes(StandardCharsets.UTF_8)));
        assertThat(confirmed.getSubjectX500Principal().getName())
                .isEqualTo("CN=" + SWISH + ",O=" + ORG + ",C=SE");
        assertThat(gatekeeper.lastConfirm.getSwishNumber()).isEqualTo(SWISH);
        assertThat(gatekeeper.lastConfirm.getOrganisationNumber()).isEqualTo(ORG);
    }

    private CertificateRequest signingRequest() throws Exception {
        JsonNode n = MAPPER.readTree(Files.readString(YUBICO_REQUEST));
        String csrPem = n.get("csr").asString();
        List<String> chain = new ArrayList<>();
        for (JsonNode c : n.get("attestationCertChain")) {
            chain.add(c.asString());
        }
        String signature = fx.signedResponseBoundTo(mandateText(1),
                new BankIdService.Mandate(ORG, SWISH, 1).canonical());

        CertificateRequest r = new CertificateRequest();
        r.setCsr(csrPem);
        r.setCertificateType(CertificateType.SIGNING);
        r.setHsmVendor(n.get("hsmVendor").asString());
        r.setAttestationCertChain(chain);
        r.setOrganisationNumber(ORG);
        r.setSwishNumber(SWISH);
        r.setBankIdSignatureResponse(signature);
        r.setBankIdOcspResponse(fx.ocspResponseBase64(signature));
        return r;
    }

    private static final class RecordingGatekeeperClient implements GatekeeperClient {

        private final GatekeeperClient delegate;
        private VerifyRequest lastVerify;
        private IssuanceConfirmRequest lastConfirm;
        private String lastVerifiedFingerprint;
        private java.util.function.Function<IssuanceConfirmRequest, IssuanceConfirmResponse> confirmOverride;
        private java.util.function.UnaryOperator<VerifyResponse> verifyOverride;

        RecordingGatekeeperClient(GatekeeperClient delegate) {
            this.delegate = delegate;
        }

        @Override
        public VerifyResponse verify(VerifyRequest request) {
            lastVerify = request;
            VerifyResponse r = delegate.verify(request);
            lastVerifiedFingerprint = r.getPublicKeyFingerprint();
            return verifyOverride != null ? verifyOverride.apply(r) : r;
        }

        @Override
        public IssuanceConfirmResponse confirm(IssuanceConfirmRequest request) {
            lastConfirm = request;
            return confirmOverride != null ? confirmOverride.apply(request) : delegate.confirm(request);
        }
    }
}
