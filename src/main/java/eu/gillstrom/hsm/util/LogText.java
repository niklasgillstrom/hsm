package eu.gillstrom.hsm.util;

/**
 * Text from a request, a certificate or an exception, made safe to write on
 * one log line (1.9.0). The same helper as in gatekeeper, where a line break
 * in a request field was measured to start a new log line that read as a
 * record of the service's own (23 December 2026).
 *
 * <p>Here it carries the messages of exceptions raised by a caller's own
 * attestation or BankID signature, which can repeat the caller's text.</p>
 *
 * <p>Every control character becomes an underscore: C0 and C1, which include
 * carriage return, line feed and NEL, and the Unicode line and paragraph
 * separators. Other characters are kept, so a name with letters outside
 * ASCII stays readable. The result is at most {@value #MAX_LENGTH}
 * characters; what follows is dropped.</p>
 */
public final class LogText {

    /** The most characters of a value that are written. */
    public static final int MAX_LENGTH = 512;

    private LogText() {
    }

    /** {@code value} without control characters and at most {@link #MAX_LENGTH} long; {@code "null"} for none. */
    public static String of(String value) {
        if (value == null) {
            return "null";
        }
        int length = Math.min(value.length(), MAX_LENGTH);
        StringBuilder out = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            char c = value.charAt(i);
            out.append(breaksLine(c) ? '_' : c);
        }
        return out.toString();
    }

    private static boolean breaksLine(char c) {
        return Character.isISOControl(c) || c == '\u2028' || c == '\u2029';
    }
}
