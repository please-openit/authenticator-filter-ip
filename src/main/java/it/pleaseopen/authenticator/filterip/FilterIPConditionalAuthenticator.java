package it.pleaseopen.authenticator.filterip;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

public class FilterIPConditionalAuthenticator implements ConditionalAuthenticator {

    private final KeycloakSession session;

    public FilterIPConditionalAuthenticator(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public boolean matchCondition(AuthenticationFlowContext authenticationFlowContext) {
        String ipSource = authenticationFlowContext.getConnection().getRemoteAddr();
        AuthenticatorConfigModel authenticatorConfig = authenticationFlowContext.getAuthenticatorConfig();
        return IpRanges.contains(authenticatorConfig.getConfig().get("Allowed IPs"), ipSource);
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {

    }

    @Override
    public void action(AuthenticationFlowContext context) {

    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return false;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {

    }

    @Override
    public void close() {

    }
}

