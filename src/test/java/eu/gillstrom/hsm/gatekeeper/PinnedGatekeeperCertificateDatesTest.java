package eu.gillstrom.hsm.gatekeeper;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import eu.gillstrom.hsm.testsupport.TestPki;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A pinned gatekeeper certificate outside its validity period is trusted as
 * before and reported in the log when it is registered (1.9.0).
 */
class PinnedGatekeeperCertificateDatesTest {

    private final ListAppender<ILoggingEvent> log = new ListAppender<>();

    @BeforeEach
    void attach() {
        log.start();
        ((Logger) LoggerFactory.getLogger(GatekeeperKeyRegistry.class)).addAppender(log);
    }

    @AfterEach
    void detach() {
        ((Logger) LoggerFactory.getLogger(GatekeeperKeyRegistry.class)).detachAppender(log);
    }

    private List<String> warnings() {
        return log.list.stream().filter(event -> event.getLevel() == Level.WARN)
                .map(ILoggingEvent::getFormattedMessage).toList();
    }

    /** A self-signed certificate valid from {@code notBefore} to {@code notAfter}. */
    private static X509Certificate certificate(String cn, Instant notBefore, Instant notAfter) throws Exception {
        KeyPair key = TestPki.newRsaKeyPair(2048);
        X500Name name = new X500Name("CN=" + cn);
        return new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(name,
                BigInteger.valueOf(System.nanoTime()), Date.from(notBefore), Date.from(notAfter), name,
                key.getPublic()).build(new JcaContentSignerBuilder("SHA256withRSA").build(key.getPrivate())));
    }

    @Test
    void anExpiredPinnedCertificateIsTrustedAndReported() throws Exception {
        Instant now = Instant.now();
        X509Certificate expired = certificate("gatekeeper-signing-2025", now.minus(400, ChronoUnit.DAYS),
                now.minus(35, ChronoUnit.DAYS));

        GatekeeperKeyRegistry registry = new GatekeeperKeyRegistry(TestPki.toPem(expired));

        assertThat(registry.trustedFingerprints()).as("it is trusted by its fingerprint").hasSize(1);
        assertThat(warnings()).singleElement().asString()
                .startsWith("swish.gatekeeper.trusted-keys: the pinned certificate 'CN=gatekeeper-signing-2025' "
                        + "expired at ")
                .endsWith("It is still trusted: a pinned certificate is trusted by its fingerprint, not by its "
                        + "dates.");
    }

    @Test
    void aCertificateWellWithinItsPeriodIsNotReported() throws Exception {
        Instant now = Instant.now();
        X509Certificate current = certificate("gatekeeper-signing", now.minus(1, ChronoUnit.DAYS),
                now.plus(365, ChronoUnit.DAYS));
        GatekeeperKeyRegistry registry = new GatekeeperKeyRegistry("");
        log.list.clear();

        registry.register(current);

        assertThat(registry.trustedFingerprints()).hasSize(1);
        assertThat(warnings()).isEmpty();
    }
}
