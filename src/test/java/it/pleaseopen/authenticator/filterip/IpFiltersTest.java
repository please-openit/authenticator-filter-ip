package it.pleaseopen.authenticator.filterip;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.Map;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.ClientAuthenticationFlowContext;
import org.keycloak.common.ClientConnection;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;

/** Checks that the three filters take the same decision. */
class IpFiltersTest {

    private final KeycloakSession session = mock(KeycloakSession.class);

    @ParameterizedTest(name = "{1} in {0}: {2}")
    @CsvSource({
            "192.168.1.10, 192.168.1.10, true",
            "192.168.1.10, 192.168.1.11, false",
            "10.0.0.1##192.168.1.10-192.168.1.20, 192.168.1.15, true",
            "10.0.0.1##192.168.1.10-192.168.1.20, 192.168.1.21, false",
            // IPv6 address ending with the bytes of an allowed IPv4 address
            "192.168.1.10, 2001:db8:bad::c0a8:10a, false",
            "192.168.1.10-192.168.1.20, 2001:db8:bad::c0a8:10f, false",
            "0.0.0.0-255.255.255.255, 2001:db8::1, false",
            // IPv4 address equal to the last bytes of an allowed IPv6 address
            "2001:db8::c0a8:10a, 192.168.1.10, false",
            // Same interface identifier in another network
            "2001:db8:1::5, 2001:db8:1::5, true",
            "2001:db8:1::5, 2001:db8:2::5, false",
            "2001:db8:1::10-2001:db8:1::20, 2001:db8:2::15, false",
            // Range over several networks, with the high bit of the interface identifier set
            "2001:db8:1::-2001:db8:3::, 2001:db8:2:0:ffff::1, true",
            "2001:db8:1::-2001:db8:3::, 2001:db8:4::1, false",
            // IPv4-mapped IPv6 address
            "192.168.1.10, ::ffff:192.168.1.10, true",
            "192.168.1.10, ::ffff:192.168.1.11, false",
            // Bounds of different families
            "192.168.1.10-2001:db8::20, 192.168.1.15, false",
            "192.168.1.10-2001:db8::20, 2001:db8::15, false",
    })
    void takeTheSameDecision(String allowedIps, String source, boolean allowed) {
        assertEquals(allowed, authenticator(allowedIps, source), "POIT-auth-IP-range");
        assertEquals(allowed, clientAuthenticator(allowedIps, source), "POIT-auth-IP-range-client");
        assertEquals(allowed, condition(allowedIps, source), "POIT-cond-auth-IP-range");
    }

    @ParameterizedTest(name = "[{0}]")
    @NullAndEmptySource
    void unknownSourceIsNotLoopback(String source) {
        takeTheSameDecision("127.0.0.1", source, false);
        takeTheSameDecision("::1", source, false);
        takeTheSameDecision("0.0.0.0-255.255.255.255", source, false);
    }

    private boolean authenticator(String allowedIps, String source) {
        AuthenticationFlowContext context = flowContext(allowedIps, source);
        Boolean[] success = new Boolean[1];
        doAnswer(call -> success[0] = true).when(context).success();
        doAnswer(call -> success[0] = false).when(context).failure(any(AuthenticationFlowError.class));
        new FilterIPAuthenticator(session).authenticate(context);
        return success[0];
    }

    private boolean clientAuthenticator(String allowedIps, String source) {
        ClientAuthenticationFlowContext context = mock(ClientAuthenticationFlowContext.class);
        ClientConnection connection = connection(source);
        when(context.getConnection()).thenReturn(connection);
        when(context.getAuthenticatorConfig()).thenReturn(config(allowedIps));
        Boolean[] success = new Boolean[1];
        doAnswer(call -> success[0] = true).when(context).success();
        doAnswer(call -> success[0] = false).when(context).failure(any(AuthenticationFlowError.class));
        new FilterIPAuthenticatorClient().authenticateClient(context);
        return success[0];
    }

    private boolean condition(String allowedIps, String source) {
        return new FilterIPConditionalAuthenticator(session).matchCondition(flowContext(allowedIps, source));
    }

    private static AuthenticationFlowContext flowContext(String allowedIps, String source) {
        AuthenticationFlowContext context = mock(AuthenticationFlowContext.class);
        ClientConnection connection = connection(source);
        when(context.getConnection()).thenReturn(connection);
        when(context.getAuthenticatorConfig()).thenReturn(config(allowedIps));
        return context;
    }

    private static ClientConnection connection(String source) {
        ClientConnection connection = mock(ClientConnection.class);
        when(connection.getRemoteAddr()).thenReturn(source);
        return connection;
    }

    private static AuthenticatorConfigModel config(String allowedIps) {
        AuthenticatorConfigModel config = new AuthenticatorConfigModel();
        config.setConfig(Map.of("Allowed IPs", allowedIps));
        return config;
    }
}
