package eu.gillstrom.hsm.service;

import eu.gillstrom.hsm.testsupport.BankIdFixture;
import eu.gillstrom.hsm.testsupport.TestPki;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;

import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.parsers.DocumentBuilderFactory;
import java.security.KeyPair;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The BankID signature is validated with XML Signature secure validation
 * switched on by name (1.9.0). It is the JDK's default, but a default the
 * system property of the same name turns off for the whole process; until
 * 1.8.0 the validation followed that property.
 */
class BankIdXmlSecureValidationTest {

    private static final String PROPERTY = "org.jcp.xml.dsig.secureValidation";

    private final String before = System.getProperty(PROPERTY);

    @AfterEach
    void restore() {
        if (before == null) {
            System.clearProperty(PROPERTY);
        } else {
            System.setProperty(PROPERTY, before);
        }
    }

    @Test
    void theValidationContextHasSecureValidationOnWhateverTheProcessWasStartedWith() throws Exception {
        System.setProperty(PROPERTY, "false");
        KeyPair key = TestPki.newRsaKeyPair(2048);
        Document document = DocumentBuilderFactory.newDefaultInstance().newDocumentBuilder().newDocument();
        document.appendChild(document.createElement("Signature"));

        DOMValidateContext context = BankIdService.validateContext(key.getPublic(), document.getDocumentElement());

        assertThat(BankIdService.SECURE_VALIDATION).isEqualTo(PROPERTY);
        assertThat(context.getProperty(PROPERTY)).isEqualTo(Boolean.TRUE);
        assertThat(context.getNode()).isSameAs(document.getDocumentElement());
        assertThat(context.getKeySelector()).isNotNull();
    }

    @Test
    void aGenuineSignatureStillVerifiesWithThePropertyOff() throws Exception {
        System.setProperty(PROPERTY, "false");
        BankIdFixture fixture = new BankIdFixture();
        BankIdService service = new BankIdService(fixture.anchors());
        String signature = fixture.signedResponseBase64("Jag godkanner avtalet");

        BankIdService.BankIdResult result = service.verify(signature, fixture.ocspResponseBase64(signature));

        assertThat(result.isValid()).as("verification error: %s", result.getError()).isTrue();
    }
}
