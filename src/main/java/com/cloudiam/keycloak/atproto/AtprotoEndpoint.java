package com.cloudiam.keycloak.atproto;

import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.FormParam;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.broker.provider.UserAuthenticationIdentityProvider.AuthenticationCallback;
import org.keycloak.broker.provider.util.IdentityBrokerState;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.ErrorPage;
import org.keycloak.services.managers.AuthenticationSessionManager;
import org.keycloak.sessions.AuthenticationSessionModel;

import java.util.Map;

/**
 * Served under /realms/{realm}/broker/{alias}/endpoint.
 */
public class AtprotoEndpoint {

    private final KeycloakSession session;
    private final AtprotoIdentityProvider provider;
    private final AuthenticationCallback callback;

    public AtprotoEndpoint(KeycloakSession session, AtprotoIdentityProvider provider, AuthenticationCallback callback) {
        this.session = session;
        this.provider = provider;
        this.callback = callback;
    }

    /**
     * The client metadata document: in production, its URL is Keycloak's {@code client_id} and authorization servers
     * fetch it to learn the redirect URI and the keys Keycloak signs client assertions with.
     */
    @GET
    @Path(AtprotoClient.METADATA_PATH)
    @Produces(MediaType.APPLICATION_JSON)
    public Response clientMetadata() {
        AtprotoClient client;
        try {
            client = AtprotoClient.of(session, provider.getConfig().getAlias());
        } catch (AtprotoException e) {
            AtprotoIdentityProvider.logFailure(e);
            return notFound("Keycloak is not served over https:// on the default port: see the server log");
        }
        if (!client.production()) {
            return notFound("Not used in development mode (Keycloak on http://127.0.0.1)");
        }
        RealmModel realm = session.getContext().getRealm();
        return Response.ok(client.metadata(session, realm, provider.getConfig()))
                // Short enough for key rotations to propagate, long enough to spare Keycloak on every login
                .header("Cache-Control", "public, max-age=300")
                .build();
    }

    /** Handle form submission: kicks off the AT Protocol OAuth flow. */
    @POST
    @Path("handle")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response submitHandle(@FormParam("handle") String handle, @FormParam("state") String state) {
        // Don't use callback.getAndVerifyAuthenticationSession() here: it consumes the one-time code embedded
        // in the state, and the AS will send that same state back to the callback, where it is verified.
        AuthenticationSessionModel authSession = findAuthenticationSession(state);
        if (authSession == null) {
            return loginExpired();
        }
        try {
            return provider.startAuthorization(authSession, handle, state);
        } catch (AtprotoException e) {
            AtprotoIdentityProvider.logFailure(e);
            return provider.handleForm(authSession, state, handle, e);
        }
    }

    /** Looks up the browser's in-progress login (auth session cookie + tab id) without touching the session code. */
    private AuthenticationSessionModel findAuthenticationSession(String state) {
        if (state == null) {
            return null;
        }
        RealmModel realm = session.getContext().getRealm();
        IdentityBrokerState brokerState;
        try {
            brokerState = IdentityBrokerState.encoded(state, realm);
        } catch (RuntimeException e) {
            return null;
        }
        if (brokerState.getClientId() == null) {
            return null;
        }
        ClientModel client = realm.getClientByClientId(brokerState.getClientId());
        if (client == null) {
            return null;
        }
        return new AuthenticationSessionManager(session).getCurrentAuthenticationSession(realm, client, brokerState.getTabId());
    }

    /** OAuth redirect back from the user's authorization server. */
    @GET
    public Response authResponse(@QueryParam("state") String state,
                                 @QueryParam("code") String code,
                                 @QueryParam("iss") String iss,
                                 @QueryParam("error") String error) {
        AuthenticationSessionModel authSession = callback.getAndVerifyAuthenticationSession(state);
        if (authSession == null) {
            return loginExpired();
        }
        if (error != null) {
            if ("access_denied".equals(error)) {
                return callback.cancelled(provider.getConfig());
            }
            AtprotoIdentityProvider.logFailure(new AtprotoException(AtprotoException.Reason.SERVER_UNAVAILABLE,
                    "Authorization server returned error " + error));
            return callback.error(provider.getConfig(), AtprotoException.Reason.SERVER_UNAVAILABLE.messageKey());
        }
        try {
            BrokeredIdentityContext identity = provider.completeAuthorization(authSession, code, iss);
            return callback.authenticated(identity);
        } catch (AtprotoException e) {
            AtprotoIdentityProvider.logFailure(e);
            return callback.error(provider.getConfig(), e.reason().messageKey());
        }
    }

    /** Without a login session Keycloak's callback can only answer with raw JSON: show the themed error page instead. */
    private Response loginExpired() {
        return ErrorPage.error(session, null, Response.Status.BAD_REQUEST, AtprotoIdentityProvider.LOGIN_EXPIRED_MESSAGE);
    }

    private static Response notFound(String message) {
        return Response.status(Response.Status.NOT_FOUND)
                .entity(Map.of("error", message))
                .type(MediaType.APPLICATION_JSON)
                .build();
    }
}
