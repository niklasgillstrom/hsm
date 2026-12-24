package eu.gillstrom.hsm.gatekeeper;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Every registry status of the gatekeeper is one this service can read
 * (1.9.0). Until 1.8.0 five were missing here, and an answer that carried
 * one of them could not be deserialised.
 */
class RegistryStatusesOfTheGatekeeperTest {

    private final JsonMapper json = JsonMapper.builder().build();

    @ParameterizedTest
    @ValueSource(strings = {"ANOMALY_CERTIFICATE_ALREADY_REGISTERED", "ANOMALY_CUSTOMER_MISMATCH", "SUPERSEDED",
        "REVOKED", "DECOMMISSIONED"})
    void aConfirmAnswerWithAStatusAddedInThisVersionIsRead(String status) throws Exception {
        IssuanceConfirmResponse response = json.readValue("{\"verificationId\":\"v-1\",\"loopClosed\":false,"
                + "\"registryStatus\":\"" + status + "\"}", IssuanceConfirmResponse.class);

        assertThat(response.getRegistryStatus()).isEqualTo(IssuanceConfirmResponse.RegistryStatus.valueOf(status));
        assertThat(response.isLoopClosed()).isFalse();
    }

    @Test
    void theStatusesAreThoseOfGatekeeper190InItsOrder() {
        assertThat(IssuanceConfirmResponse.RegistryStatus.values()).extracting(Enum::name).containsExactly(
                "VERIFIED_AND_ISSUED", "VERIFIED_NOT_ISSUED", "REJECTED_NOT_ISSUED",
                "ANOMALY_ISSUED_DESPITE_REJECTION", "ANOMALY_PUBLIC_KEY_MISMATCH", "ANOMALY_UNKNOWN_VERIFICATION",
                "ANOMALY_NONCE_MISMATCH", "ANOMALY_CERTIFICATE_ALREADY_REGISTERED", "ANOMALY_CUSTOMER_MISMATCH",
                "SUPERSEDED", "REVOKED", "DECOMMISSIONED");
    }
}
