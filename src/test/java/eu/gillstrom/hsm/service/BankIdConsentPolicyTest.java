package eu.gillstrom.hsm.service;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class BankIdConsentPolicyTest {

    private static final String ORG = "5569743098";
    private static final String SWISH = "1231015932";
    private static final String TL = "5569641234";
    private static final String MANDATE = "Bolagsnamn AB (556974-3098) ger härmed Teknisk leverantör AB "
            + "(556964-1234) fullmakt att hämta fyra (4) Swish-certifikat för Swish-nummer 1231015932 "
            + "kopplat till TL-nummer 9876543210.";

    private final BankIdConsentPolicy policy = new BankIdConsentPolicy(TL);

    @Test
    @DisplayName("A mandate naming the organisation and Swish number, from an allowed relying party, passes")
    void mandateFromAllowedRelyingPartyPasses() {
        assertThat(policy.violations(TL, MANDATE, ORG, SWISH, 4)).isEmpty();
    }

    @Test
    @DisplayName("The relying party may be given with a hyphen")
    void relyingPartyWithHyphenPasses() {
        assertThat(policy.violations("556964-1234", MANDATE, ORG, SWISH, 4)).isEmpty();
    }

    @Test
    @DisplayName("A 12-digit organisation number matches its 10-digit form in the text")
    void twelveDigitOrganisationNumberMatches() {
        assertThat(policy.violations(TL, MANDATE, "16" + ORG, SWISH, 4)).isEmpty();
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
    @DisplayName("A harmless text without the request's numbers is refused")
    void harmlessTextIsRefused() {
        assertThat(policy.violations(TL, "Logga in hos Teknisk leverantör AB", ORG, SWISH, 4))
                .filteredOn(v -> v.startsWith("BANKID_VISIBLE_TEXT_MISMATCH"))
                .hasSize(3);
    }

    @Test
    @DisplayName("A text naming another organisation or Swish number is refused")
    void otherNumbersAreRefused() {
        assertThat(policy.violations(TL, MANDATE, "5569743099", SWISH, 4))
                .anyMatch(v -> v.contains("organisation number"));
        assertThat(policy.violations(TL, MANDATE, ORG, "1231015933", 4))
                .anyMatch(v -> v.contains("Swish number"));
    }

    @Test
    @DisplayName("A number embedded in a longer digit run does not count")
    void embeddedNumberDoesNotCount() {
        String text = "Avtal 155697430981 och 91231015932";

        assertThat(policy.violations(TL, text, ORG, SWISH, 0))
                .filteredOn(v -> v.startsWith("BANKID_VISIBLE_TEXT_MISMATCH"))
                .hasSize(2);
    }

    @Test
    @DisplayName("The visible text must state the mandate's count in parentheses")
    void theCountMustBeStated() {
        assertThat(policy.violations(TL, MANDATE, ORG, SWISH, 4)).isEmpty();
        assertThat(policy.violations(TL, MANDATE.replace("(4)", "( 4 )"), ORG, SWISH, 4)).isEmpty();
        assertThat(policy.violations(TL, MANDATE, ORG, SWISH, 5))
                .singleElement().asString().startsWith("BANKID_VISIBLE_TEXT_MISMATCH").contains("(5)");
        assertThat(policy.violations(TL, MANDATE.replace(" (4)", ""), ORG, SWISH, 4))
                .singleElement().asString().contains("number of certificates");
        // "fyra" alone, or 4 without parentheses, does not state the count.
        assertThat(policy.violations(TL, MANDATE.replace("(4)", "4"), ORG, SWISH, 4)).hasSize(1);
        // A one-certificate mandate must say so too.
        assertThat(policy.violations(TL, MANDATE, ORG, SWISH, 1))
                .singleElement().asString().contains("(1)");
        // A parenthesised number that merely contains the count is not it.
        assertThat(policy.violations(TL, MANDATE.replace("(4)", "(14)"), ORG, SWISH, 4)).hasSize(1);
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
