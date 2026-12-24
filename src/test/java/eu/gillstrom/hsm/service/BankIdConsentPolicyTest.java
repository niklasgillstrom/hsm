package eu.gillstrom.hsm.service;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class BankIdConsentPolicyTest {

    private static final String ORG = "5569743098";
    private static final String SWISH = "1231015932";
    private static final String TL = "5569641234";
    /** The built-in mandate text for ORG, SWISH and four certificates. */
    private static final String MANDATE = "Fullmakt f\u00f6r Swish-certifikat\n"
            + "Organisationsnummer 5569743098, Swish-nummer 1231015932\nH\u00f6gst 4 certifikat";
    private static final String MISMATCH = "BANKID_VISIBLE_TEXT_MISMATCH: the text the signatory approved is not "
            + "the mandate text of swish.bankid.visible-text-template with the organisation number, the Swish "
            + "number and the number of certificates of this request";

    private final BankIdConsentPolicy policy = new BankIdConsentPolicy(TL);

    @Test
    @DisplayName("The mandate text for this request, from an allowed relying party, passes")
    void mandateFromAllowedRelyingPartyPasses() {
        assertThat(policy.violations(TL, MANDATE, ORG, SWISH, 4)).isEmpty();
        assertThat(BankIdConsentPolicy.DEFAULT_VISIBLE_TEXT_TEMPLATE).isEqualTo("Fullmakt f\u00f6r Swish-certifikat\n"
                + "Organisationsnummer <organisationsnummer>, Swish-nummer <Swish-nummer>\nH\u00f6gst <antal> certifikat");
        assertThat(policy.visibleTextFor(ORG, SWISH, 4)).as("what the relying party has to show").isEqualTo(MANDATE);
    }

    @Test
    @DisplayName("The relying party may be given with a hyphen")
    void relyingPartyWithHyphenPasses() {
        assertThat(policy.violations("556964-1234", MANDATE, ORG, SWISH, 4)).isEmpty();
    }

    @Test
    @DisplayName("The organisation number may be written with a hyphen, and a 12-digit one as its 10 digits")
    void theOrganisationNumberMayBeWrittenInItsUsualForms() {
        String hyphenated = MANDATE.replace("5569743098", "556974-3098");
        assertThat(policy.violations(TL, hyphenated, ORG, SWISH, 4)).isEmpty();
        assertThat(policy.violations(TL, MANDATE, "556974-3098", SWISH, 4)).as("hyphen in the request").isEmpty();

        assertThat(policy.violations(TL, MANDATE, "16" + ORG, SWISH, 4)).isEmpty();
        assertThat(policy.violations(TL, hyphenated, "16" + ORG, SWISH, 4)).isEmpty();
        assertThat(policy.violations(TL, MANDATE.replace(ORG, "16" + ORG), "16" + ORG, SWISH, 4)).isEmpty();
        assertThat(policy.violations(TL, MANDATE.replace(ORG, "16556974-3098"), "16" + ORG, SWISH, 4)).isEmpty();
        // Only a number that starts with 16 has a short form, and a 10-digit one has no long form.
        assertThat(policy.violations(TL, MANDATE, "19" + ORG, SWISH, 4)).containsExactly(MISMATCH);
        assertThat(policy.violations(TL, MANDATE.replace(ORG, "16" + ORG), ORG, SWISH, 4)).containsExactly(MISMATCH);
        // The hyphen stands before the last four digits and nowhere else.
        assertThat(policy.violations(TL, MANDATE.replace(ORG, "55697-43098"), ORG, SWISH, 4))
                .containsExactly(MISMATCH);
        assertThat(policy.violations(TL, MANDATE.replace(ORG, "556974 3098"), ORG, SWISH, 4))
                .containsExactly(MISMATCH);
    }

    @Test
    @DisplayName("A relying party not on the list is refused")
    void foreignRelyingPartyIsRefused() {
        assertThat(policy.violations("5566778899", MANDATE, ORG, SWISH, 4))
                .anyMatch(v -> v.startsWith("BANKID_RELYING_PARTY_NOT_ALLOWED"));
    }

    @Test
    @DisplayName("A missing relying party is refused")
    void missingRelyingPartyIsRefused() {
        assertThat(policy.violations(null, MANDATE, ORG, SWISH, 4))
                .anyMatch(v -> v.startsWith("BANKID_RELYING_PARTY_NOT_ALLOWED"));
    }

    @Test
    @DisplayName("An empty allow-list refuses every relying party")
    void emptyAllowListRefusesAll() {
        assertThat(new BankIdConsentPolicy("").violations(TL, MANDATE, ORG, SWISH, 4))
                .anyMatch(v -> v.startsWith("BANKID_RELYING_PARTY_NOT_ALLOWED"));
    }

    @Test
    @DisplayName("Another text is refused, also one that contains the request's three values")
    void anotherTextIsRefused() {
        assertThat(policy.violations(TL, "Logga in hos Teknisk leverant\u00f6r AB", ORG, SWISH, 4))
                .containsExactly(MISMATCH);
        // What 1.8.0 accepted: the three values somewhere in a text about something else.
        assertThat(policy.violations(TL, "Godk\u00e4nn inloggning. Referens 5569743098, 1231015932 (4)", ORG, SWISH, 4))
                .containsExactly(MISMATCH);
        assertThat(policy.violations(TL, null, ORG, SWISH, 4)).containsExactly(MISMATCH);
        assertThat(policy.violations(TL, "", ORG, SWISH, 4)).containsExactly(MISMATCH);
    }

    @Test
    @DisplayName("Nothing may stand before, after or inside the mandate text")
    void nothingMayBeAdded() {
        assertThat(policy.violations(TL, "Logga in.\n" + MANDATE, ORG, SWISH, 4)).containsExactly(MISMATCH);
        assertThat(policy.violations(TL, MANDATE + "\nsamt ytterligare 95 certifikat", ORG, SWISH, 4))
                .containsExactly(MISMATCH);
        assertThat(policy.violations(TL, MANDATE.replace("H\u00f6gst", "Minst"), ORG, SWISH, 4))
                .containsExactly(MISMATCH);
        assertThat(policy.violations(TL, MANDATE.replace("Swish-certifikat", "swish-certifikat"), ORG, SWISH, 4))
                .as("letter case counts").containsExactly(MISMATCH);
        assertThat(policy.violations(TL, MANDATE.replace(", Swish", ",  Swish"), ORG, SWISH, 4))
                .as("so does a second space").containsExactly(MISMATCH);
        assertThat(policy.violations(TL, MANDATE.replace("\n", " "), ORG, SWISH, 4))
                .as("and a line break replaced by a space").containsExactly(MISMATCH);
    }

    @Test
    @DisplayName("Line breaks may be CR LF or CR, and white space around the text is ignored")
    void lineBreaksAndSurroundingWhiteSpace() {
        assertThat(policy.violations(TL, MANDATE.replace("\n", "\r\n"), ORG, SWISH, 4)).isEmpty();
        assertThat(policy.violations(TL, MANDATE.replace("\n", "\r"), ORG, SWISH, 4)).isEmpty();
        assertThat(policy.violations(TL, "\n  " + MANDATE + " \r\n", ORG, SWISH, 4)).isEmpty();
    }

    @Test
    @DisplayName("A text for another organisation, Swish number or count is refused")
    void otherValuesAreRefused() {
        assertThat(policy.violations(TL, MANDATE, "5569743099", SWISH, 4)).containsExactly(MISMATCH);
        assertThat(policy.violations(TL, MANDATE, ORG, "1231015933", 4)).containsExactly(MISMATCH);
        assertThat(policy.violations(TL, MANDATE, ORG, SWISH, 5)).containsExactly(MISMATCH);
        assertThat(policy.violations(TL, MANDATE, ORG, SWISH, 1)).containsExactly(MISMATCH);
        // A number that merely contains the value is not it.
        assertThat(policy.violations(TL, MANDATE.replace("H\u00f6gst 4", "H\u00f6gst 14"), ORG, SWISH, 4))
                .containsExactly(MISMATCH);
        assertThat(policy.violations(TL, MANDATE.replace(SWISH, "9" + SWISH), ORG, SWISH, 4))
                .containsExactly(MISMATCH);
        assertThat(policy.violations(TL, MANDATE.replace(ORG, "1" + ORG + "1"), ORG, SWISH, 4))
                .containsExactly(MISMATCH);
    }

    @Test
    @DisplayName("A request without a value is never matched by a text")
    void aMissingValueMatchesNothing() {
        assertThat(policy.violations(TL, MANDATE, ORG, "", 4)).containsExactly(MISMATCH);
        assertThat(policy.violations(TL, MANDATE, ORG, null, 4)).containsExactly(MISMATCH);
        assertThat(policy.violations(TL, MANDATE.replace(SWISH, ""), ORG, "", 4)).containsExactly(MISMATCH);
        assertThat(policy.violations(TL, MANDATE, "", SWISH, 4)).containsExactly(MISMATCH);
        assertThat(policy.violations(TL, MANDATE.replace(ORG, ""), null, SWISH, 4)).containsExactly(MISMATCH);
        // An organisation number of four digits or fewer has no hyphenated form.
        assertThat(policy.violations(TL, MANDATE.replace(ORG, "1234"), "1234", SWISH, 4)).isEmpty();
        assertThat(policy.violations(TL, MANDATE.replace(ORG, "-1234"), "1234", SWISH, 4)).containsExactly(MISMATCH);
        assertThat(policy.violations(TL, MANDATE.replace(ORG, "1-2345"), "12345", SWISH, 4)).isEmpty();
    }

    @Test
    @DisplayName("Without a mandate the text is still checked, with any count of one or two digits")
    void withoutAMandateTheRestOfTheTextIsStillChecked() {
        assertThat(policy.violations(TL, MANDATE, ORG, SWISH, 0)).isEmpty();
        assertThat(policy.violations(TL, MANDATE.replace("H\u00f6gst 4", "H\u00f6gst 99"), ORG, SWISH, 0)).isEmpty();
        assertThat(policy.violations(TL, MANDATE.replace("H\u00f6gst 4", "H\u00f6gst 100"), ORG, SWISH, 0))
                .containsExactly(MISMATCH);
        assertThat(policy.violations(TL, MANDATE.replace("H\u00f6gst 4", "H\u00f6gst 0"), ORG, SWISH, 0))
                .containsExactly(MISMATCH);
        assertThat(policy.violations(TL, MANDATE.replace("H\u00f6gst 4", "H\u00f6gst 04"), ORG, SWISH, -1))
                .containsExactly(MISMATCH);
        assertThat(policy.violations(TL, MANDATE, "5569743099", SWISH, 0)).containsExactly(MISMATCH);
    }

    @Test
    @DisplayName("Another template can be set, and one that lacks a placeholder stops the start")
    void theTemplateIsASetting() {
        BankIdConsentPolicy own = new BankIdConsentPolicy(TL, true,
                "  <antal> st certifikat f\u00f6r <Swish-nummer>\r\n(<organisationsnummer>) [.*]  ");

        assertThat(own.visibleTextFor(ORG, SWISH, 2))
                .isEqualTo("2 st certifikat f\u00f6r 1231015932\n(5569743098) [.*]");
        assertThat(own.violations(TL, "2 st certifikat f\u00f6r 1231015932\n(556974-3098) [.*]", ORG, SWISH, 2))
                .isEmpty();
        assertThat(own.violations(TL, "2 st certifikat f\u00f6r 1231015932\n(5569743098) [xx]", ORG, SWISH, 2))
                .as("the template's own characters are matched literally").containsExactly(MISMATCH);
        assertThat(own.violations(TL, MANDATE, ORG, SWISH, 4)).containsExactly(MISMATCH);

        for (String placeholder : new String[] {"<organisationsnummer>", "<Swish-nummer>", "<antal>"}) {
            String lacking = BankIdConsentPolicy.DEFAULT_VISIBLE_TEXT_TEMPLATE.replace(placeholder, "x");
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> new BankIdConsentPolicy(TL, true, lacking))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessage("swish.bankid.visible-text-template lacks the placeholder " + placeholder
                            + ". Refusing to start: the signatory has to be shown the organisation number, the "
                            + "Swish number and the number of certificates.");
        }
    }

    @Test
    @DisplayName("A template that is not set, or set to nothing, is the built-in text")
    void anUnsetTemplateIsTheBuiltInText() {
        assertThat(new BankIdConsentPolicy(TL, true, null).visibleTextFor(ORG, SWISH, 4)).isEqualTo(MANDATE);
        assertThat(new BankIdConsentPolicy(TL, true, "  \n").visibleTextFor(ORG, SWISH, 4)).isEqualTo(MANDATE);
        try (var context = new org.springframework.context.annotation.AnnotationConfigApplicationContext()) {
            context.register(BankIdConsentPolicy.class);
            context.refresh();
            assertThat(context.getBean(BankIdConsentPolicy.class).visibleTextFor(ORG, SWISH, 4)).isEqualTo(MANDATE);
        }
        try (var context = new org.springframework.context.annotation.AnnotationConfigApplicationContext()) {
            context.getEnvironment().getPropertySources().addFirst(
                    new org.springframework.core.env.MapPropertySource("test", java.util.Map.of(
                            "swish.bankid.visible-text-template", "<organisationsnummer>/<Swish-nummer>/<antal>")));
            context.register(BankIdConsentPolicy.class);
            context.refresh();
            assertThat(context.getBean(BankIdConsentPolicy.class).visibleTextFor(ORG, SWISH, 4))
                    .isEqualTo("5569743098/1231015932/4");
        }
    }

    // ---- signing act --------------------------------------------------------------------------

    private static final String NOT_A_SIGNING_KEY = "BANKID_NOT_A_SIGNING_KEY: the signatory's certificate does "
            + "not assert the nonRepudiation key usage, which the certificate of a BankID signing key does "
            + "(swish.bankid.require-signing-act)";

    private static String notASigningAct(String found) {
        return "BANKID_NOT_A_SIGNING_ACT: clientInfo/funcId in the signed BankID data is " + found
                + ", not 'Signing': the signature is not that of a signing order (swish.bankid.require-signing-act)";
    }

    @Test
    @DisplayName("A signing order signed with a signing key is a signing act")
    void aSigningOrderWithASigningKeyPasses() {
        assertThat(policy.signingActViolations("Signing", true)).isEmpty();
    }

    @Test
    @DisplayName("An identification, or signed data that does not say, is not a signing act")
    void anIdentificationIsRefusedAndNamed() {
        assertThat(policy.signingActViolations("Identification", true))
                .containsExactly(notASigningAct("'Identification'"));
        assertThat(policy.signingActViolations(null, true)).containsExactly(notASigningAct("absent"));
        // The comparison is exact.
        assertThat(policy.signingActViolations("signing", true)).containsExactly(notASigningAct("'signing'"));
        assertThat(policy.signingActViolations("", true)).containsExactly(notASigningAct("not a word"));
    }

    @Test
    @DisplayName("A funcId is repeated in the refusal only when it is a word of at most 32 letters")
    void onlyAPlainWordIsRepeated() {
        assertThat(policy.signingActViolations("A".repeat(32), true))
                .containsExactly(notASigningAct("'" + "A".repeat(32) + "'"));
        for (String funcId : new String[] {"A".repeat(33), "Signing\nforged line", "Signing ", "Sign1ng", "<b>"}) {
            assertThat(policy.signingActViolations(funcId, true)).containsExactly(notASigningAct("not a word"));
        }
    }

    @Test
    @DisplayName("A certificate that does not assert nonRepudiation is not that of a signing key")
    void aKeyWithoutNonRepudiationIsRefused() {
        assertThat(policy.signingActViolations("Signing", false)).containsExactly(NOT_A_SIGNING_KEY);
        assertThat(policy.signingActViolations("Identification", false))
                .containsExactly(notASigningAct("'Identification'"), NOT_A_SIGNING_KEY);
    }

    @Test
    @DisplayName("With the requirement switched off nothing about the act is checked")
    void theRequirementCanBeSwitchedOff() {
        BankIdConsentPolicy off = new BankIdConsentPolicy(TL, false);

        assertThat(off.signingActViolations("Identification", false)).isEmpty();
        assertThat(off.signingActViolations(null, false)).isEmpty();
        // The other checks are as they were.
        assertThat(off.violations(TL, MANDATE, ORG, SWISH, 4)).isEmpty();
        assertThat(off.violations("5566778899", MANDATE, ORG, SWISH, 4)).hasSize(1);
        assertThat(new BankIdConsentPolicy(TL, true).signingActViolations("Identification", true)).hasSize(1);
    }

    /** The property reaches the bean, and absent it the requirement is on. */
    @Test
    void theRequirementIsOnUnlessThePropertySaysOtherwise() {
        try (var context = new org.springframework.context.annotation.AnnotationConfigApplicationContext()) {
            context.register(BankIdConsentPolicy.class);
            context.refresh();
            assertThat(context.getBean(BankIdConsentPolicy.class).signingActViolations("Identification", true))
                    .hasSize(1);
        }
        try (var context = new org.springframework.context.annotation.AnnotationConfigApplicationContext()) {
            context.getEnvironment().getPropertySources().addFirst(
                    new org.springframework.core.env.MapPropertySource("test",
                            java.util.Map.of("swish.bankid.require-signing-act", "false")));
            context.register(BankIdConsentPolicy.class);
            context.refresh();
            assertThat(context.getBean(BankIdConsentPolicy.class).signingActViolations("Identification", true))
                    .isEmpty();
        }
    }
}
