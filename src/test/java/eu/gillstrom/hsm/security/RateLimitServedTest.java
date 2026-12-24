package eu.gillstrom.hsm.security;

import jakarta.servlet.Filter;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/**
 * The limit on requests per caller as the running application applies it
 * (1.9.0): the filter is registered, counts per address, and answers 429
 * before the request reaches an endpoint.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.MOCK)
@TestPropertySource(properties = {
    "swish.gatekeeper.mode=mock",
    "swish.issuance.mode=mock",
    "swish.signatory-rights.mode=fail-closed",
    "swish.limits.rate.capacity=3",
    "swish.limits.rate.period-seconds=3600"})
class RateLimitServedTest {

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private List<Filter> filters;

    private static MockHttpServletRequestBuilder healthFrom(String address) {
        return get("/api/v1/attestation/health").with(request -> {
            request.setRemoteAddr(address);
            return request;
        });
    }

    @Test
    void theFourthRequestFromAnAddressIsRefused() throws Exception {
        MockMvc mvc = MockMvcBuilders.webAppContextSetup(context)
                .addFilters(filters.toArray(new Filter[0])).build();

        for (int i = 0; i < 3; i++) {
            assertThat(mvc.perform(healthFrom("198.51.100.1")).andReturn().getResponse().getStatus())
                    .as("request %d reaches the endpoint", i + 1).isEqualTo(200);
        }
        MvcResult fourth = mvc.perform(healthFrom("198.51.100.1")).andReturn();

        assertThat(fourth.getResponse().getStatus()).isEqualTo(429);
        assertThat(Long.parseLong(fourth.getResponse().getHeader("Retry-After"))).isBetween(1L, 1200L);
        assertThat(fourth.getResponse().getContentAsString()).contains("rate_limit_exceeded");
        assertThat(mvc.perform(healthFrom("198.51.100.2")).andReturn().getResponse().getStatus())
                .as("another address is not affected").isEqualTo(200);
    }
}
