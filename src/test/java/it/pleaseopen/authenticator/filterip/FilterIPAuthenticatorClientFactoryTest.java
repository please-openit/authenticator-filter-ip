package it.pleaseopen.authenticator.filterip;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Map;
import java.util.ServiceLoader;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.keycloak.authentication.ClientAuthenticatorFactory;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;

class FilterIPAuthenticatorClientFactoryTest {

    private final FilterIPAuthenticatorClientFactory factory = new FilterIPAuthenticatorClientFactory();

    @Test
    void exportsNoAdapterConfiguration() {
        assertEquals(Map.of(), factory.getAdapterConfiguration(mock(KeycloakSession.class), mock(ClientModel.class)));
        assertEquals(Set.of(), factory.getAdapterConfigurationSecretKeys());
    }

    /**
     * Reflection is used because the compiler does not catch an API change when Maven reuses
     * classes compiled against another Keycloak version.
     */
    @Test
    void implementsEveryAbstractMethod() throws NoSuchMethodException {
        for (Method method : ClientAuthenticatorFactory.class.getMethods()) {
            Method resolved = factory.getClass().getMethod(method.getName(), method.getParameterTypes());
            assertFalse(Modifier.isAbstract(resolved.getModifiers()), () -> "Not implemented: " + method);
        }
    }

    @Test
    void isRegistered() {
        assertEquals("POIT-auth-IP-range-client", factory.getId());
        assertTrue(ServiceLoader.load(ClientAuthenticatorFactory.class).stream()
                .anyMatch(provider -> provider.type().equals(FilterIPAuthenticatorClientFactory.class)));
    }
}
