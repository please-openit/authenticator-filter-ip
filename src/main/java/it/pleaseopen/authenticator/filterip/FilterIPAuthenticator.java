package it.pleaseopen.authenticator.filterip;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

public class FilterIPAuthenticator implements Authenticator {

    private static final Logger LOG = Logger.getLogger(FilterIPAuthenticator.class);

    private final KeycloakSession session;

    public FilterIPAuthenticator(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        String ipSource = context.getConnection().getRemoteAddr();
        LOG.info("Filter IP - source : "+ipSource);
        AuthenticatorConfigModel authenticatorConfig = context.getAuthenticatorConfig();
        if (IpRanges.contains(authenticatorConfig.getConfig().get("Allowed IPs"), ipSource)) {
            context.success();
        } else {
            context.failure(AuthenticationFlowError.ACCESS_DENIED);
        }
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
