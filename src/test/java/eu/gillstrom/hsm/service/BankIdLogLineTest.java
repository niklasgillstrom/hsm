package eu.gillstrom.hsm.service;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A malformed BankID signature is logged on one line and without a stack
 * trace (1.9.0). Until 1.8.0 each one wrote a trace of some forty lines.
 */
class BankIdLogLineTest {

    @Test
    void aSignatureThatIsNotOneIsOneLogLine() {
        ListAppender<ILoggingEvent> log = new ListAppender<>();
        log.start();
        Logger logger = (Logger) LoggerFactory.getLogger(BankIdService.class);
        logger.addAppender(log);
        try {
            BankIdService.BankIdResult result = new BankIdService(true).verify("not\r\nbase64", "nor this");

            assertThat(result.isValid()).isFalse();
            assertThat(log.list).isNotEmpty();
            ILoggingEvent event = log.list.get(log.list.size() - 1);
            assertThat(event.getFormattedMessage()).startsWith("BankID verification failed: ")
                    .doesNotContain("\n").doesNotContain("\r");
            assertThat(event.getThrowableProxy()).as("no stack trace").isNull();
        } finally {
            logger.detachAppender(log);
        }
    }
}
