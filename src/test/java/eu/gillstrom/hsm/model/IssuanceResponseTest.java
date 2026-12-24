package eu.gillstrom.hsm.model;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import eu.gillstrom.hsm.gatekeeper.ConfirmationCanonicalizer;
import eu.gillstrom.hsm.gatekeeper.GatekeeperKeyRegistry;
import eu.gillstrom.hsm.gatekeeper.IssuanceConfirmResponse;
import eu.gillstrom.hsm.gatekeeper.ReceiptVerifier;
import eu.gillstrom.hsm.gatekeeper.VerifyResponse;
import eu.gillstrom.hsm.issuance.IssuedCertificate;
import eu.gillstrom.hsm.testsupport.TestPki;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * What the audit record says about the issued certificate and about the
 * gatekeeper's confirmation.
 *
 * <p>A certificate whose confirm did not close the supervisory loop must not
 * be delivered (INTEGRATION_GUIDE.md), and until 1.7.0 the two responses that
 * report that state carried it. The confirmation, for its part, was kept
 * without its signature, so the record could not show who had said that the
 * loop was closed.</p>
 */
class IssuanceResponseTest {

    private static final Instant FROM = Instant.parse("2026-11-01T00:00:00Z");
    private static final Instant TO = Instant.parse("2028-11-01T00:00:00Z");

    private static X509Certificate leaf;
    private static IssuedCertificate issued;

    @BeforeAll
    static void certificate() throws Exception {
        leaf = TestPki.selfSignedCa(TestPki.newRsaKeyPair(2048), "Issued For A Test");
        issued = new IssuedCertificate(TestPki.toPem(leaf), "CN=CA", "CN=leaf", FROM, TO, "iss-1", "v-1");
    }

    private static void assertIdentifiedButWithheld(IssuanceResponse r) {
        IssuanceResponse.IssuedCertificateSummary c = r.getCertificate();
        assertThat(c.getCertificatePem()).as("the certificate itself").isNull();
        assertThat(c.getSerialNumber()).isEqualTo(leaf.getSerialNumber().toString(16));
        assertThat(c.getIssuerDn()).isEqualTo("CN=CA");
        assertThat(c.getSubjectDn()).isEqualTo("CN=leaf");
        assertThat(c.getNotBefore()).isEqualTo(FROM);
        assertThat(c.getNotAfter()).isEqualTo(TO);
        assertThat(c.getIssuanceId()).isEqualTo("iss-1");
        assertThat(c.getVerifyReceiptId()).isEqualTo("v-1");
        assertThat(r.isIssued()).isTrue();
    }

    @Test
    void aCertificateWhoseConfirmFailedIsIdentifiedAndNotHandedOver() throws Exception {
        IssuanceResponse r = IssuanceResponse.issuedButConfirmFailed(
                VerificationResponse.builder().build(), new VerifyResponse(), issued, "timeout");

        assertThat(r.getStage()).isEqualTo(IssuanceResponse.Stage.ISSUED_BUT_GATEKEEPER_CONFIRM_FAILED);
        assertIdentifiedButWithheld(r);
        assertThat(r.getConfirmResponse()).isNull();
        assertThat(r.getErrors()).containsExactly("Certificate issued but gatekeeper confirm call failed: timeout. "
                + "The supervisory loop is open; follow up with the operating NCA. The certificate is not "
                + "included in this response: it must not be delivered before the loop is closed. Nothing "
                + "revokes it by itself: if the loop cannot be closed, the operator has to have it revoked at "
                + "the issuer.");
        assertThat(json(r)).doesNotContain("BEGIN CERTIFICATE");
    }

    @Test
    void aCertificateWhoseConfirmDidNotCloseTheLoopIsIdentifiedAndNotHandedOver() throws Exception {
        IssuanceConfirmResponse confirm = IssuanceConfirmResponse.builder().verificationId("v-1").build();

        IssuanceResponse r = IssuanceResponse.issuedButConfirmNotClosed(
                VerificationResponse.builder().build(), new VerifyResponse(), issued, confirm, "loopClosed=false");

        assertThat(r.getStage()).isEqualTo(IssuanceResponse.Stage.ISSUED_BUT_CONFIRM_NOT_CLOSED);
        assertIdentifiedButWithheld(r);
        assertThat(r.getConfirmResponse().getVerificationId()).isEqualTo("v-1");
        assertThat(r.getErrors()).containsExactly("Certificate issued but the gatekeeper confirm did not close "
                + "the supervisory loop: loopClosed=false. Treat as an anomaly; follow up with the operating NCA. "
                + "The certificate is not included in this response: it must not be delivered before the loop "
                + "is closed. Nothing revokes it by itself: if the loop cannot be closed, the operator has to "
                + "have it revoked at the issuer.");
        assertThat(json(r)).doesNotContain("BEGIN CERTIFICATE");
    }

    @Test
    void aCertificateThatMayBeDeliveredIsHandedOverWithItsSerialNumber() throws Exception {
        for (IssuanceResponse r : List.of(
                IssuanceResponse.issuedAndConfirmed(VerificationResponse.builder().build(), new VerifyResponse(), issued,
                        new IssuanceConfirmResponse()),
                IssuanceResponse.issuedTransportNotSupervised(VerificationResponse.builder().build(), issued))) {
            IssuanceResponse.IssuedCertificateSummary c = r.getCertificate();

            assertThat(c.getCertificatePem()).as("%s", r.getStage()).isEqualTo(issued.certificatePem());
            assertThat(c.getSerialNumber()).isEqualTo(leaf.getSerialNumber().toString(16));
            assertThat(c.getIssuerDn()).isEqualTo("CN=CA");
            assertThat(c.getSubjectDn()).isEqualTo("CN=leaf");
            assertThat(c.getNotBefore()).isEqualTo(FROM);
            assertThat(c.getNotAfter()).isEqualTo(TO);
            assertThat(c.getIssuanceId()).isEqualTo("iss-1");
            assertThat(c.getVerifyReceiptId()).isEqualTo("v-1");
            assertThat(r.getErrors()).isEmpty();
            assertThat(json(r)).contains("BEGIN CERTIFICATE");
        }
    }

    @Test
    void aSummaryOfNoCertificateIsNoneAndAnUnreadableOneHasNoSerialNumber() {
        assertThat(IssuanceResponse.IssuedCertificateSummary.from(null)).isNull();
        assertThat(IssuanceResponse.IssuedCertificateSummary.withheld(null)).isNull();

        for (String pem : new String[] {null, "", "-----BEGIN CERTIFICATE-----", "not a certificate"}) {
            IssuedCertificate unreadable = new IssuedCertificate(pem, "CN=CA", "CN=leaf", FROM, TO, "iss-2", null);

            assertThat(IssuanceResponse.IssuedCertificateSummary.withheld(unreadable).getSerialNumber()).isNull();
            IssuanceResponse.IssuedCertificateSummary given = IssuanceResponse.IssuedCertificateSummary
                    .from(unreadable);
            assertThat(given.getSerialNumber()).isNull();
            assertThat(given.getCertificatePem()).isEqualTo(pem);
            assertThat(given.getIssuanceId()).isEqualTo("iss-2");
        }
    }

    // ---- the gatekeeper's confirmation ---------------------------------------------------------

    @Test
    void theRetainedConfirmationReverifiesFromTheSummary() throws Exception {
        KeyPair kp = TestPki.newRsaKeyPair(2048);
        X509Certificate cert = TestPki.selfSignedCa(kp, "Gatekeeper Signing Test");
        GatekeeperKeyRegistry registry = new GatekeeperKeyRegistry("");
        registry.register(cert);
        ReceiptVerifier verifier = new ReceiptVerifier(registry);
        IssuanceConfirmResponse confirm = IssuanceConfirmResponse.builder()
                .verificationId("v-1")
                .loopClosed(true)
                .publicKeyMatch(true)
                .expectedPublicKeyFingerprint("aa:bb")
                .actualPublicKeyFingerprint("aa:bb")
                .registryStatus(IssuanceConfirmResponse.RegistryStatus.VERIFIED_AND_ISSUED)
                .processedTimestamp("2026-11-10T00:00:00Z")
                .anomalies(List.of("a|b", "c;d"))
                .signingCertificate(TestPki.toPem(cert))
                .build();
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(kp.getPrivate());
        sig.update(ConfirmationCanonicalizer.canonicalize(confirm));
        confirm.setSignature(Base64.getEncoder().encodeToString(sig.sign()));

        IssuanceResponse.IssuanceConfirmResponseSummary summary =
                IssuanceResponse.IssuanceConfirmResponseSummary.from(confirm);

        assertThat(summary.getSignatureBase64()).isEqualTo(confirm.getSignature());
        assertThat(summary.getSigningCertificatePem()).isEqualTo(confirm.getSigningCertificate());
        assertThat(summary.toConfirmResponse()).isEqualTo(confirm);
        assertThat(verifier.verifyConfirmation(summary.toConfirmResponse())).isTrue();

        // What the record says is what the gatekeeper signed: any field changed
        // in the record is a signature that no longer verifies.
        summary.setLoopClosed(false);
        assertThat(verifier.verifyConfirmation(summary.toConfirmResponse())).isFalse();
    }

    private static String json(IssuanceResponse r) throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode tree = mapper.valueToTree(r);
        // The receipt and the confirmation carry the gatekeeper's certificate, not the issued one.
        return tree.path("certificate").toString();
    }
}
