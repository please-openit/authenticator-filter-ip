package it.pleaseopen.authenticator.filterip;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.ClientAuthenticationFlowContext;
import org.keycloak.authentication.ClientAuthenticator;
import org.keycloak.models.AuthenticatorConfigModel;

public class FilterIPAuthenticatorClient implements ClientAuthenticator {

    private static final Logger LOG = Logger.getLogger(FilterIPAuthenticatorClient.class);
    public FilterIPAuthenticatorClient(){

    }

    @Override
    public void authenticateClient(ClientAuthenticationFlowContext context) {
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
    public void close() {

    }
}
