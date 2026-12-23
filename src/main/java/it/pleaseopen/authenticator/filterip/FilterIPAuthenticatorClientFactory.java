package it.pleaseopen.authenticator.filterip;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.ClientAuthenticator;
import org.keycloak.authentication.ClientAuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.*;

public class FilterIPAuthenticatorClientFactory implements ClientAuthenticatorFactory {
    @Override
    public String getDisplayType() {
        return "Filter by IP";
    }

    @Override
    public String getReferenceCategory() {
        return null;
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public List<ProviderConfigProperty> getConfigPropertiesPerClient() {
        ProviderConfigProperty providerConfigProperty = new ProviderConfigProperty();
        providerConfigProperty.setType(ProviderConfigProperty.MULTIVALUED_STRING_TYPE);
        providerConfigProperty.setName("Allowed IPs");
        providerConfigProperty.setLabel("List of IP address allowed");
        providerConfigProperty.setHelpText("Each IP listed will be allowed, all other results to an authentication failed. Ranges are allowed separated by a '-' ");
        providerConfigProperty.setDefaultValue("127.0.0.1");
        List<ProviderConfigProperty> providerConfigProperties = new ArrayList<>();
        providerConfigProperties.add(providerConfigProperty);
        return providerConfigProperties;
    }

    @Override
    public Set<String> getProtocolAuthenticatorMethods(String loginProtocol) {
        return Collections.emptySet();
    }

    public static final AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = {
            AuthenticationExecutionModel.Requirement.REQUIRED,
            AuthenticationExecutionModel.Requirement.DISABLED,
    };

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return REQUIREMENT_CHOICES;
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public String getHelpText() {
        return "Filter authentication by IP address";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        ProviderConfigProperty providerConfigProperty = new ProviderConfigProperty();
        providerConfigProperty.setType(ProviderConfigProperty.MULTIVALUED_STRING_TYPE);
        providerConfigProperty.setName("Allowed IPs");
        providerConfigProperty.setLabel("List of IP address allowed");
        providerConfigProperty.setHelpText("Each IP listed will be allowed, all other results to an authentication failed");
        List<ProviderConfigProperty> providerConfigProperties = new ArrayList<>();
        providerConfigProperties.add(providerConfigProperty);
        return providerConfigProperties;
    }

    @Override
    public ClientAuthenticator create() {
        return new FilterIPAuthenticatorClient();
    }

    @Override
    public ClientAuthenticator create(KeycloakSession keycloakSession) {
        return new FilterIPAuthenticatorClient();
    }

    @Override
    public void init(Config.Scope scope) {

    }

    @Override
    public void postInit(KeycloakSessionFactory keycloakSessionFactory) {

    }

    @Override
    public void close() {

    }

    @Override
    public String getId() {
        return "POIT-auth-IP-range-client";
    }

    // Called when an admin exports the adapter configuration of a client. The client is filtered on its
    // IP address and presents no credential, so there is nothing to export.
    @Override
    public Map<String, Object> getAdapterConfiguration(KeycloakSession session, ClientModel client) {
        return Collections.emptyMap();
    }

    // getAdapterConfiguration exposes no value, so there is no secret to mask for read-only admins.
    @Override
    public Set<String> getAdapterConfigurationSecretKeys() {
        return Collections.emptySet();
    }
}
