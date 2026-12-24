package eu.gillstrom.hsm.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * What the BankID signatory must have seen, and who must have asked.
 *
 * <p>The request binding in {@code usrNonVisibleData} proves that the
 * signature belongs to this request, but the signatory never sees that string.
 * Without the two checks here, any company with its own BankID agreement could
 * have a signatory approve a harmless text with the binding hidden in the
 * non-visible data, and the signature would authorise a certificate.</p>
 *
 * <ol>
 *   <li><b>Relying party.</b> The organisation number of the BankID relying
 *       party ({@code srvInfo} in the signed data, i.e. the party whose BankID
 *       agreement started the order) must be in
 *       {@code swish.bankid.allowed-relying-parties}. Empty by default, which
 *       refuses every request until the operator names the technical suppliers
 *       it accepts.</li>
 *   <li><b>Visible text.</b> {@code usrVisibleData} must be the mandate text
 *       of {@code swish.bankid.visible-text-template} with the request's
 *       organisation number, its Swish number and the number of certificates
 *       of the mandate filled in, and nothing else (1.9.0). The default is
 *       {@link #DEFAULT_VISIBLE_TEXT_TEMPLATE}. The organisation number may be
 *       written with a hyphen (556954-1234), and line breaks may be CR LF;
 *       every other character has to match. Until 1.8.0 the text only had to
 *       contain the three values somewhere, so the party that started the
 *       order could put them in a text about something else and have the
 *       signatory approve that.</li>
 *   <li><b>Signing act.</b> The signature must come from a signing order, not
 *       from an identification: {@code clientInfo/funcId} in the signed data
 *       must be {@code Signing}, and the signatory's certificate must assert
 *       the nonRepudiation key usage ({@link #signingActViolations}). A
 *       BankID identification can show the holder a text as well, and until
 *       1.7.0 its signature was accepted as a mandate. On by default;
 *       {@code swish.bankid.require-signing-act=false} switches it off. The
 *       value {@code Signing} and the key usage are those of the signature
 *       format as FriBID documents it; BankID hands out its own specification
 *       on request, and the check has not been run against a production
 *       signature (CROSS_REFERENCE.md, GAP list).</li>
 * </ol>
 */
@Component
public class BankIdConsentPolicy {

    private static final Logger log = LoggerFactory.getLogger(BankIdConsentPolicy.class);

    public static final String REQUIRE_SIGNING_ACT_PROPERTY = "swish.bankid.require-signing-act";

    public static final String VISIBLE_TEXT_TEMPLATE_PROPERTY = "swish.bankid.visible-text-template";
    /** Where the template has the request's organisation number. */
    public static final String ORGANISATION_NUMBER_PLACEHOLDER = "<organisationsnummer>";
    /** Where the template has the request's Swish number. */
    public static final String SWISH_NUMBER_PLACEHOLDER = "<Swish-nummer>";
    /** Where the template has the number of certificates of the mandate. */
    public static final String COUNT_PLACEHOLDER = "<antal>";
    /** The text the signatory is shown unless another template is set. */
    public static final String DEFAULT_VISIBLE_TEXT_TEMPLATE = "Fullmakt f\u00f6r Swish-certifikat\n"
            + "Organisationsnummer " + ORGANISATION_NUMBER_PLACEHOLDER + ", Swish-nummer "
            + SWISH_NUMBER_PLACEHOLDER + "\nH\u00f6gst " + COUNT_PLACEHOLDER + " certifikat";
    private static final Pattern PLACEHOLDER = Pattern.compile(Pattern.quote(ORGANISATION_NUMBER_PLACEHOLDER)
            + "|" + Pattern.quote(SWISH_NUMBER_PLACEHOLDER) + "|" + Pattern.quote(COUNT_PLACEHOLDER));
    /** {@code clientInfo/funcId} of a signing order; an identification states {@code Identification}. */
    static final String FUNC_ID_SIGNING = "Signing";
    /** A funcId is repeated in an error only when it is a short word. */
    private static final Pattern PLAIN_WORD = Pattern.compile("[A-Za-z]{1,32}");

    private final Set<String> allowedRelyingParties;
    private final boolean requireSigningAct;
    private final String visibleTextTemplate;

    /** A policy that requires a signing act and the default mandate text. */
    public BankIdConsentPolicy(String allowedRelyingParties) {
        this(allowedRelyingParties, true);
    }

    /** A policy with the default mandate text. */
    public BankIdConsentPolicy(String allowedRelyingParties, boolean requireSigningAct) {
        this(allowedRelyingParties, requireSigningAct, DEFAULT_VISIBLE_TEXT_TEMPLATE);
    }

    @Autowired
    public BankIdConsentPolicy(
            @Value("${swish.bankid.allowed-relying-parties:}") String allowedRelyingParties,
            @Value("${" + REQUIRE_SIGNING_ACT_PROPERTY + ":true}") boolean requireSigningAct,
            @Value("${" + VISIBLE_TEXT_TEMPLATE_PROPERTY + ":}") String visibleTextTemplate) {
        // Not set, or set to nothing: the default text.
        this.visibleTextTemplate = checkedTemplate(visibleTextTemplate == null || visibleTextTemplate.isBlank()
                ? DEFAULT_VISIBLE_TEXT_TEMPLATE : visibleTextTemplate);
        this.requireSigningAct = requireSigningAct;
        this.allowedRelyingParties = Arrays.stream(
                        allowedRelyingParties == null ? new String[0] : allowedRelyingParties.split(","))
                .map(BankIdConsentPolicy::digits)
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
        if (this.allowedRelyingParties.isEmpty()) {
            log.warn("BankIdConsentPolicy: swish.bankid.allowed-relying-parties is empty. Every request "
                    + "will be refused until the accepted BankID relying parties are configured.");
        }
    }

    /** @return the violations, empty if the signature satisfies both checks */
    public List<String> violations(String relyingPartyOrgNumber, String usrVisibleData,
            String organisationNumber, String swishNumber, int mandateCount) {
        List<String> out = new ArrayList<>();
        String rp = digits(relyingPartyOrgNumber);
        if (rp.isEmpty() || !allowedRelyingParties.contains(rp)) {
            out.add("BANKID_RELYING_PARTY_NOT_ALLOWED: the BankID order was started by relying party "
                    + (rp.isEmpty() ? "<none>" : rp)
                    + ", which is not in swish.bankid.allowed-relying-parties");
        }
        if (!mandateText(digits(organisationNumber), digits(swishNumber), mandateCount)
                .matcher(lines(usrVisibleData)).matches()) {
            out.add("BANKID_VISIBLE_TEXT_MISMATCH: the text the signatory approved is not the mandate text of "
                    + VISIBLE_TEXT_TEMPLATE_PROPERTY + " with the organisation number, the Swish number and the "
                    + "number of certificates of this request");
        }
        return out;
    }

    /**
     * The template as one pattern for this request: its own characters
     * literally, and at each placeholder the request's value. Without a
     * mandate ({@code mandateCount} below 1, which the binding check refuses
     * by itself) any count of one or two digits stands at its placeholder.
     */
    private Pattern mandateText(String organisationNumber, String swishNumber, int mandateCount) {
        StringBuilder pattern = new StringBuilder();
        java.util.regex.Matcher placeholder = PLACEHOLDER.matcher(visibleTextTemplate);
        int from = 0;
        while (placeholder.find()) {
            pattern.append(Pattern.quote(visibleTextTemplate.substring(from, placeholder.start())));
            switch (placeholder.group()) {
                case ORGANISATION_NUMBER_PLACEHOLDER -> pattern.append(organisationNumberForms(organisationNumber));
                case SWISH_NUMBER_PLACEHOLDER -> pattern.append(valueOrNothing(swishNumber));
                default -> pattern.append(mandateCount > 0 ? String.valueOf(mandateCount) : "[1-9][0-9]?");
            }
            from = placeholder.end();
        }
        pattern.append(Pattern.quote(visibleTextTemplate.substring(from)));
        return Pattern.compile(pattern.toString());
    }

    /** The ways an organisation number may be written: as its digits, or with a hyphen before the last four. */
    private static String organisationNumberForms(String digits) {
        if (digits.length() < 5) {
            return valueOrNothing(digits);
        }
        List<String> forms = new ArrayList<>(List.of(digits, hyphenated(digits)));
        // A 12-digit form ("16" + the 10 digits) is commonly written as 10 digits.
        if (digits.length() == 12 && digits.startsWith("16")) {
            forms.add(digits.substring(2));
            forms.add(hyphenated(digits.substring(2)));
        }
        return forms.stream().map(Pattern::quote).collect(Collectors.joining("|", "(?:", ")"));
    }

    private static String hyphenated(String digits) {
        return digits.substring(0, digits.length() - 4) + "-" + digits.substring(digits.length() - 4);
    }

    /** {@code value} literally, or a pattern that matches nothing when the request has none. */
    private static String valueOrNothing(String value) {
        return value.isEmpty() ? "(?!)" : Pattern.quote(value);
    }

    /** The text with its line breaks as LF and without white space around it. */
    private static String lines(String text) {
        return text == null ? "" : text.replace("\r\n", "\n").replace('\r', '\n').strip();
    }

    /**
     * The template in the form texts are compared with. Each placeholder
     * has to be there, or the signatory would not have seen that value;
     * a template that lacks one stops the start.
     */
    static String checkedTemplate(String template) {
        String normalised = lines(template);
        for (String placeholder : List.of(ORGANISATION_NUMBER_PLACEHOLDER, SWISH_NUMBER_PLACEHOLDER,
                COUNT_PLACEHOLDER)) {
            if (!normalised.contains(placeholder)) {
                throw new IllegalStateException(VISIBLE_TEXT_TEMPLATE_PROPERTY + " lacks the placeholder "
                        + placeholder + ". Refusing to start: the signatory has to be shown the organisation "
                        + "number, the Swish number and the number of certificates.");
            }
        }
        return normalised;
    }

    /** The mandate text for a request, as the party that starts the BankID order has to show it. */
    public String visibleTextFor(String organisationNumber, String swishNumber, int mandateCount) {
        return visibleTextTemplate.replace(ORGANISATION_NUMBER_PLACEHOLDER, digits(organisationNumber))
                .replace(SWISH_NUMBER_PLACEHOLDER, digits(swishNumber))
                .replace(COUNT_PLACEHOLDER, String.valueOf(mandateCount));
    }

    /**
     * @param funcId            {@code clientInfo/funcId} of the signed data, or null
     * @param nonRepudiationKey whether the signatory's certificate asserts nonRepudiation
     * @return the violations; empty when the requirement is off or the
     *         signature is that of a signing order
     */
    public List<String> signingActViolations(String funcId, boolean nonRepudiationKey) {
        List<String> out = new ArrayList<>();
        if (requireSigningAct && !FUNC_ID_SIGNING.equals(funcId)) {
            String found = funcId == null ? "absent"
                    : PLAIN_WORD.matcher(funcId).matches() ? "'" + funcId + "'" : "not a word";
            out.add("BANKID_NOT_A_SIGNING_ACT: clientInfo/funcId in the signed BankID data is " + found
                    + ", not 'Signing': the signature is not that of a signing order ("
                    + REQUIRE_SIGNING_ACT_PROPERTY + ")");
        }
        if (requireSigningAct && !nonRepudiationKey) {
            out.add("BANKID_NOT_A_SIGNING_KEY: the signatory's certificate does not assert the "
                    + "nonRepudiation key usage, which the certificate of a BankID signing key does ("
                    + REQUIRE_SIGNING_ACT_PROPERTY + ")");
        }
        return out;
    }

    private static String digits(String s) {
        return s == null ? "" : s.replaceAll("\\D", "");
    }
}
