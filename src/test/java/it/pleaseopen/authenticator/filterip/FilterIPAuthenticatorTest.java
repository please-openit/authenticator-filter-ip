package it.pleaseopen.authenticator.filterip;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.Map;
import java.util.ServiceLoader;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.common.ClientConnection;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;

/** Tests POIT-auth-IP-range. Several addresses or ranges are separated by "##", as Keycloak stores them. */
class FilterIPAuthenticatorTest {

    private static final String ALLOWED = "allowed";

    @ParameterizedTest(name = "{1} allowed by {0}")
    @CsvSource({
            // Single address
            "192.168.1.10, 192.168.1.10",
            // Range, bounds included
            "192.168.1.10-192.168.1.20, 192.168.1.10",
            "192.168.1.10-192.168.1.20, 192.168.1.15",
            "192.168.1.10-192.168.1.20, 192.168.1.20",
            // Range over several subnets, with octets above 127
            "10.0.0.250-10.0.2.5, 10.0.1.200",
            "200.0.0.0-223.255.255.255, 203.0.113.7",
            // Any entry of the list
            "10.0.0.1##192.168.1.10, 10.0.0.1",
            "10.0.0.1##192.168.1.10, 192.168.1.10",
            "10.0.0.1##192.168.1.10-192.168.1.20##172.16.0.1, 192.168.1.15",
            // IPv6
            "2001:db8::10, 2001:db8::10",
            "2001:db8::10-2001:db8::20, 2001:db8::15",
    })
    void allows(String allowedIps, String source) {
        assertEquals(ALLOWED, authenticate(allowedIps, source));
    }

    @ParameterizedTest(name = "{1} denied by {0}")
    @CsvSource({
            "192.168.1.10, 192.168.1.11",
            "192.168.1.10-192.168.1.20, 192.168.1.9",
            "192.168.1.10-192.168.1.20, 192.168.1.21",
            "192.168.1.10-192.168.1.20, 192.168.2.15",
            "10.0.0.1##192.168.1.10-192.168.1.20, 10.0.0.2",
            "2001:db8::10, 2001:db8::11",
            "2001:db8::10-2001:db8::20, 2001:db8::21",
    })
    void denies(String allowedIps, String source) {
        assertEquals(AuthenticationFlowError.ACCESS_DENIED, authenticate(allowedIps, source));
    }

    @Test
    void invalidEntryIsDenied() {
        assertEquals(AuthenticationFlowError.ACCESS_DENIED, authenticate("not:an:ip", "192.168.1.10"));
    }

    @Test
    void invalidEntryDoesNotHideTheNextOnes() {
        assertEquals(ALLOWED, authenticate("not:an:ip##192.168.1.10", "192.168.1.10"));
    }

    @Test
    void isRegistered() {
        assertEquals("POIT-auth-IP-range", new FilterIPAuthenticatorFactory().getId());
        assertTrue(ServiceLoader.load(AuthenticatorFactory.class).stream()
                .anyMatch(provider -> provider.type().equals(FilterIPAuthenticatorFactory.class)));
    }

    /**
     * Returns {@link #ALLOWED} or the error of the flow. The authenticator reports a failure for each entry
     * that does not match, and Keycloak only keeps the last result, so this does too.
     */
    private static Object authenticate(String allowedIps, String source) {
        AuthenticatorConfigModel config = new AuthenticatorConfigModel();
        config.setConfig(Map.of("Allowed IPs", allowedIps));
        ClientConnection connection = mock(ClientConnection.class);
        when(connection.getRemoteAddr()).thenReturn(source);

        AuthenticationFlowContext context = mock(AuthenticationFlowContext.class);
        when(context.getConnection()).thenReturn(connection);
        when(context.getAuthenticatorConfig()).thenReturn(config);
        Object[] result = new Object[1];
        doAnswer(call -> result[0] = ALLOWED).when(context).success();
        doAnswer(call -> result[0] = call.getArgument(0)).when(context).failure(any(AuthenticationFlowError.class));

        new FilterIPAuthenticator(mock(KeycloakSession.class)).authenticate(context);
        return result[0];
    }
}
