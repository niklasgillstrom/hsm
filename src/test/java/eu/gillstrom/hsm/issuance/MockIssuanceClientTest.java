package eu.gillstrom.hsm.issuance;

import eu.gillstrom.hsm.model.CertificateRequest;
import eu.gillstrom.hsm.testsupport.TestPki;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MockIssuanceClientTest {

    private static final String PASSWORD = "mock-ca-test";
    private static final String ALIAS = "mock-ca";

    @TempDir
    Path tempDir;

    @Test
    void configuredCaKeystoreIssuesCertificatesThatChainToThatCa() throws Exception {
        KeyPair caKeyPair = TestPki.newRsaKeyPair(2048);
        X509Certificate caCertificate = TestPki.selfSignedCa(caKeyPair, "Configured Mock CA");
        Path keystore = writeKeystore(caKeyPair, caCertificate, ALIAS);

        MockIssuanceClient client = new MockIssuanceClient(keystore.toString(), PASSWORD, ALIAS);
        client.init();

        X509Certificate leaf = issueFor(client);

        assertThat(client.caCertificate()).isEqualTo(caCertificate);
        assertThat(leaf.getIssuerX500Principal()).isEqualTo(caCertificate.getSubjectX500Principal());
        leaf.verify(caCertificate.getPublicKey());
    }

    @Test
    void configuredCaKeystoreWithoutAliasUsesItsOnlyKeyEntry() throws Exception {
        KeyPair caKeyPair = TestPki.newRsaKeyPair(2048);
        X509Certificate caCertificate = TestPki.selfSignedCa(caKeyPair, "Configured Mock CA Without Alias");
        Path keystore = writeKeystore(caKeyPair, caCertificate, ALIAS);

        MockIssuanceClient client = new MockIssuanceClient(keystore.toString(), PASSWORD, "");
        client.init();

        issueFor(client).verify(caCertificate.getPublicKey());
    }

    @Test
    void configuredCaKeystoreWithUnknownAliasFailsAtStartUp() throws Exception {
        KeyPair caKeyPair = TestPki.newRsaKeyPair(2048);
        X509Certificate caCertificate = TestPki.selfSignedCa(caKeyPair, "Configured Mock CA Unknown Alias");
        Path keystore = writeKeystore(caKeyPair, caCertificate, ALIAS);

        MockIssuanceClient client = new MockIssuanceClient(keystore.toString(), PASSWORD, "no-such-alias");

        assertThatThrownBy(client::init).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("holds no private key entry under alias no-such-alias");
    }

    @Test
    void aKeystoreWithoutAKeyEntryFailsAtStartUpAndNamesNoAlias() throws Exception {
        KeyPair caKeyPair = TestPki.newRsaKeyPair(2048);
        X509Certificate caCertificate = TestPki.selfSignedCa(caKeyPair, "Certificate Only");
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);
        keyStore.setCertificateEntry(ALIAS, caCertificate);
        Path file = tempDir.resolve("certificate-only.p12");
        try (OutputStream out = Files.newOutputStream(file)) {
            keyStore.store(out, PASSWORD.toCharArray());
        }

        MockIssuanceClient client = new MockIssuanceClient(file.toString(), PASSWORD, "");

        assertThatThrownBy(client::init).isInstanceOf(IllegalStateException.class)
                .hasMessageEndingWith("holds no private key entry");
    }

    @Test
    void theGeneratedCaIsA2048BitRsaCaValidNowAndForAYear() throws Exception {
        MockIssuanceClient client = new MockIssuanceClient();
        client.init();
        X509Certificate ca = client.caCertificate();

        ca.checkValidity();
        assertThat(ca.getNotAfter().toInstant())
                .isAfter(java.time.Instant.now().plus(java.time.Duration.ofDays(364)));
        assertThat(((java.security.interfaces.RSAPublicKey) ca.getPublicKey()).getModulus().bitLength())
                .isEqualTo(2048);
        assertThat(ca.getBasicConstraints()).isNotNegative();
    }

    @Test
    void withoutConfiguredKeystoreEachInstanceGeneratesItsOwnCa() throws Exception {
        MockIssuanceClient first = new MockIssuanceClient();
        first.init();
        MockIssuanceClient second = new MockIssuanceClient();
        second.init();

        X509Certificate leaf = issueFor(first);

        leaf.verify(first.caCertificate().getPublicKey());
        assertThat(first.caCertificate().getPublicKey()).isNotEqualTo(second.caCertificate().getPublicKey());
    }

    private X509Certificate issueFor(MockIssuanceClient client) throws Exception {
        KeyPair subjectKeyPair = TestPki.newRsaKeyPair(2048);
        CertificateRequest request = new CertificateRequest();
        request.setCsr(TestPki.csrPem(subjectKeyPair, "mock-subject", subjectKeyPair.getPrivate()));
        request.setOrganisationNumber("5569743098");
        request.setSwishNumber("1231015932");

        IssuedCertificate issued = client.issue(request, "verification-id");

        X509Certificate leaf = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(
                new ByteArrayInputStream(issued.certificatePem().getBytes(StandardCharsets.US_ASCII)));
        assertThat(leaf.getPublicKey()).isEqualTo(subjectKeyPair.getPublic());
        assertThat(issued.verifyReceiptId()).isEqualTo("verification-id");
        return leaf;
    }

    private Path writeKeystore(KeyPair keyPair, X509Certificate certificate, String alias) throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);
        keyStore.setKeyEntry(alias, keyPair.getPrivate(), PASSWORD.toCharArray(), new Certificate[] {certificate});
        Path file = tempDir.resolve(alias + ".p12");
        try (OutputStream out = Files.newOutputStream(file)) {
            keyStore.store(out, PASSWORD.toCharArray());
        }
        return file;
    }

    @Test
    void aCsrWithTheNewCertificateRequestLabelIsIssued() throws Exception {
        // It passed verification and failed here until 1.6.0.
        MockIssuanceClient client = new MockIssuanceClient();
        client.init();
        java.security.KeyPair kp = eu.gillstrom.hsm.testsupport.TestPki.newRsaKeyPair(2048);
        String pem = eu.gillstrom.hsm.testsupport.TestPki.csrPem(kp, "Test", kp.getPrivate())
                .replace("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST");
        eu.gillstrom.hsm.model.CertificateRequest request = new eu.gillstrom.hsm.model.CertificateRequest();
        request.setCsr(pem);
        request.setOrganisationNumber("5569743098");
        request.setSwishNumber("1231015932");

        var issued = client.issue(request, "VID");

        var cert = (java.security.cert.X509Certificate) java.security.cert.CertificateFactory.getInstance("X.509")
                .generateCertificate(new java.io.ByteArrayInputStream(
                        issued.certificatePem().getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        org.assertj.core.api.Assertions.assertThat(cert.getPublicKey().getEncoded()).isEqualTo(kp.getPublic().getEncoded());
    }

    /**
     * The subject is that of a Swish customer certificate, C=SE, O=organisation
     * number, CN=Swish number (1.9.0): the gatekeeper compares the two numbers
     * with those of the verification. Until 1.8.0 it was CN=mock-issued, O=hsm,
     * L=test for every customer.
     */
    @Test
    void theCertificateNamesTheCustomerAsASwishCertificateDoes() throws Exception {
        MockIssuanceClient client = new MockIssuanceClient();
        client.init();

        X509Certificate leaf = issueFor(client);

        assertThat(leaf.getSubjectX500Principal().getName()).isEqualTo("CN=1231015932,O=5569743098,C=SE");
        org.bouncycastle.asn1.x500.X500Name subject =
                org.bouncycastle.asn1.x500.X500Name.getInstance(leaf.getSubjectX500Principal().getEncoded());
        assertThat(subject.getRDNs()).as("three attributes, country first, as Getswish issues it").hasSize(3);
        assertThat(subject.getRDNs()[0].getFirst().getType())
                .isEqualTo(org.bouncycastle.asn1.x500.style.BCStyle.C);
    }

    @Test
    void aRequestWithoutEitherNumberIsNotIssuedFor() throws Exception {
        MockIssuanceClient client = new MockIssuanceClient();
        client.init();
        KeyPair key = TestPki.newRsaKeyPair(2048);
        String[][] numbers = {{null, "1231015932"}, {" ", "1231015932"}, {"5569743098", null}, {"5569743098", ""}};

        for (String[] pair : numbers) {
            CertificateRequest request = new CertificateRequest();
            request.setCsr(TestPki.csrPem(key, "mock-subject", key.getPrivate()));
            request.setOrganisationNumber(pair[0]);
            request.setSwishNumber(pair[1]);

            org.assertj.core.api.Assertions.assertThatThrownBy(() -> client.issue(request, "verification-id"))
                    .isInstanceOf(IssuanceException.class)
                    .hasMessage("Mock issuance failed: the request names no organisation number or no Swish number");
        }
    }
}
