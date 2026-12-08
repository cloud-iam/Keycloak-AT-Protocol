package com.cloudiam.keycloak.atproto;

import com.cloudiam.keycloak.atproto.AtprotoException.Reason;
import com.fasterxml.jackson.databind.JsonNode;
import com.nimbusds.jose.jwk.ECKey;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriBuilder;
import org.jboss.logging.Logger;
import org.keycloak.broker.provider.AbstractIdentityProvider;
import org.keycloak.broker.provider.AuthenticationRequest;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.events.EventBuilder;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.FederatedIdentityModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.sessions.AuthenticationSessionModel;

import java.net.URI;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * "Sign in with AT Protocol" identity provider.
 * <p>
 * Unlike an OIDC provider there is no fixed issuer: the authorization server is discovered per user from their
 * handle, and the identity (the DID in {@code sub}) is verified by resolving it back.
 */
public class AtprotoIdentityProvider extends AbstractIdentityProvider<AtprotoIdentityProviderConfig> {

    private static final Logger LOG = Logger.getLogger(AtprotoIdentityProvider.class);

    static final String SCOPE = "atproto";
    static final String HANDLE_FORM_TEMPLATE = "atproto-handle.ftl";
    static final String LOGIN_EXPIRED_MESSAGE = "atprotoLoginExpired";

    // Auth session notes carrying flow state between the redirect and the callback
    static final String NOTE_DPOP_KEY = "atproto.dpop_key";
    static final String NOTE_DPOP_NONCE = "atproto.dpop_nonce";
    static final String NOTE_PKCE_VERIFIER = "atproto.pkce_verifier";
    static final String NOTE_ISSUER = "atproto.issuer";
    static final String NOTE_TOKEN_ENDPOINT = "atproto.token_endpoint";
    static final String NOTE_REVOCATION_ENDPOINT = "atproto.revocation_endpoint";
    static final String NOTE_EXPECTED_DID = "atproto.expected_did";
    private static final List<String> NOTES = List.of(NOTE_DPOP_KEY, NOTE_DPOP_NONCE, NOTE_PKCE_VERIFIER, NOTE_ISSUER,
            NOTE_TOKEN_ENDPOINT, NOTE_REVOCATION_ENDPOINT, NOTE_EXPECTED_DID);

    private final AtprotoResolver resolver;
    private final AtprotoOAuthClient oauth;

    public AtprotoIdentityProvider(KeycloakSession session, AtprotoIdentityProviderConfig config) {
        this(session, config, new AtprotoResolver(), new AtprotoOAuthClient());
    }

    AtprotoIdentityProvider(KeycloakSession session, AtprotoIdentityProviderConfig config,
                            AtprotoResolver resolver, AtprotoOAuthClient oauth) {
        super(session, config);
        this.resolver = resolver;
        this.oauth = oauth;
    }

    /**
     * Called when the user clicks the AT Protocol button. We don't know their authorization server yet,
     * so unless a {@code login_hint} was passed we first ask for their handle.
     */
    @Override
    public Response performLogin(AuthenticationRequest request) {
        AuthenticationSessionModel authSession = request.getAuthenticationSession();
        String state = request.getState().getEncoded();
        String loginHint = authSession.getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM);
        if (loginHint != null && !loginHint.isBlank()) {
            try {
                return startAuthorization(authSession, loginHint, state);
            } catch (AtprotoException e) {
                logFailure(e);
                return handleForm(authSession, state, loginHint, e);
            }
        }
        return handleForm(authSession, state, null, null);
    }

    @Override
    public Object callback(RealmModel realm, AuthenticationCallback callback, EventBuilder event) {
        return new AtprotoEndpoint(session, this, callback);
    }

    /** The "enter your handle" page, rendered with the realm's login theme. */
    Response handleForm(AuthenticationSessionModel authSession, String state, String handle, AtprotoException error) {
        LoginFormsProvider form = session.getProvider(LoginFormsProvider.class)
                .setAuthenticationSession(authSession)
                .setAttribute("atprotoAction", handleFormAction())
                .setAttribute("atprotoState", state)
                .setAttribute("atprotoHandle", handle == null ? "" : handle)
                .setAttribute("atprotoProviderName", getConfig().getDisplayName() == null
                        ? "AT Protocol" : getConfig().getDisplayName());
        if (error != null) {
            form.setError(error.reason().messageKey()).setStatus(Response.Status.BAD_REQUEST);
        }
        return form.createForm(HANDLE_FORM_TEMPLATE);
    }

    /** Resolve the handle, push the authorization request, redirect to the user's authorization server. */
    Response startAuthorization(AuthenticationSessionModel authSession, String rawHandle, String state) {
        // Local checks first (handle syntax, Keycloak's URL, client key), all before any outbound request
        String handle = AtprotoSyntax.normalizeHandle(rawHandle);
        AtprotoClient client = AtprotoClient.of(session, getConfig().getAlias());
        AtprotoOAuthClient.ClientAuth auth = client.auth(session, session.getContext().getRealm(), getConfig().getAlias());
        String did = resolver.resolveHandle(handle);
        String pds = AtprotoResolver.pdsEndpoint(resolver.resolveDidDocument(did));
        String issuer = resolver.authorizationServerFor(pds);
        AuthorizationServer as = resolver.authorizationServer(issuer, client.production());
        LOG.debugf("AT Protocol login: handle=%s did=%s pds=%s issuer=%s", handle, did, pds, issuer);

        ECKey dpopKey = Dpop.generateKey();
        String verifier = AtprotoOAuthClient.newPkceVerifier();

        AtprotoOAuthClient.DpopResponse par = oauth.pushAuthorizationRequest(
                as, auth, client.redirectUri(), SCOPE, state, verifier, handle, dpopKey);

        authSession.setAuthNote(NOTE_DPOP_KEY, dpopKey.toJSONString());
        authSession.setAuthNote(NOTE_PKCE_VERIFIER, verifier);
        authSession.setAuthNote(NOTE_ISSUER, as.issuer());
        authSession.setAuthNote(NOTE_TOKEN_ENDPOINT, as.tokenEndpoint());
        if (as.revocationEndpoint() != null) {
            authSession.setAuthNote(NOTE_REVOCATION_ENDPOINT, as.revocationEndpoint());
        }
        authSession.setAuthNote(NOTE_EXPECTED_DID, did);
        if (par.dpopNonce() != null) {
            authSession.setAuthNote(NOTE_DPOP_NONCE, par.dpopNonce());
        }

        String authorizeUrl = UriBuilder.fromUri(as.authorizationEndpoint())
                .queryParam("client_id", AtprotoHttp.encode(auth.clientId()))
                .queryParam("request_uri", AtprotoHttp.encode(par.body().path("request_uri").asText()))
                .build().toString();
        return Response.seeOther(URI.create(authorizeUrl)).build();
    }

    /** Verify iss, exchange the code, then verify the returned DID really belongs to that server. */
    BrokeredIdentityContext completeAuthorization(AuthenticationSessionModel authSession, String code, String iss) {
        String expectedIssuer = authSession.getAuthNote(NOTE_ISSUER);
        String expectedDid = authSession.getAuthNote(NOTE_EXPECTED_DID);
        if (expectedIssuer == null || expectedDid == null) {
            throw new AtprotoException(Reason.VERIFICATION_FAILED, "No AT Protocol login in progress");
        }
        if (!expectedIssuer.equals(iss)) {
            throw new AtprotoException(Reason.VERIFICATION_FAILED, "Issuer mismatch: expected " + expectedIssuer + " got " + iss);
        }
        if (code == null || code.isBlank()) {
            throw new AtprotoException(Reason.VERIFICATION_FAILED, "No authorization code");
        }

        AtprotoClient client = AtprotoClient.of(session, getConfig().getAlias());
        AtprotoOAuthClient.ClientAuth auth = client.auth(session, session.getContext().getRealm(), getConfig().getAlias());
        AuthorizationServer as = new AuthorizationServer(expectedIssuer, null, null,
                authSession.getAuthNote(NOTE_TOKEN_ENDPOINT), authSession.getAuthNote(NOTE_REVOCATION_ENDPOINT));
        ECKey dpopKey = Dpop.parseKey(authSession.getAuthNote(NOTE_DPOP_KEY));
        String verifier = authSession.getAuthNote(NOTE_PKCE_VERIFIER);
        String nonce = authSession.getAuthNote(NOTE_DPOP_NONCE);
        // One use only: the code, verifier and DPoP key are done with after this request
        NOTES.forEach(authSession::removeAuthNote);

        AtprotoOAuthClient.DpopResponse token = oauth.exchangeCode(as, auth, client.redirectUri(), code, verifier,
                dpopKey, nonce);
        JsonNode body = token.body();
        try {
            return verifiedIdentity(authSession, body, expectedIssuer, expectedDid);
        } finally {
            // Keycloak only needed the DID: end the session on the user's server so no usable token outlives the login
            String refreshToken = body.path("refresh_token").asText(null);
            oauth.revoke(as, auth, refreshToken != null ? refreshToken : body.path("access_token").asText(null),
                    dpopKey, token.dpopNonce());
        }
    }

    private BrokeredIdentityContext verifiedIdentity(AuthenticationSessionModel authSession, JsonNode body,
                                                     String expectedIssuer, String expectedDid) {
        if (!body.hasNonNull("scope")
                || !Arrays.asList(body.path("scope").asText().split(" ")).contains(SCOPE)) {
            throw new AtprotoException(Reason.VERIFICATION_FAILED, "Granted scope does not include " + SCOPE);
        }
        if (!"DPoP".equalsIgnoreCase(body.path("token_type").asText())) {
            throw new AtprotoException(Reason.VERIFICATION_FAILED, "Expected a DPoP-bound token");
        }
        String did = AtprotoSyntax.requireDid(body.path("sub").asText(null), Reason.VERIFICATION_FAILED);
        if (!expectedDid.equals(did)) {
            throw new AtprotoException(Reason.WRONG_ACCOUNT, "Logged in as " + did + " but expected " + expectedDid);
        }

        // Reverse check: the DID's own PDS must point at the authorization server that issued this token.
        // Without it, any authorization server could claim any DID.
        JsonNode didDoc = resolver.resolveDidDocument(did);
        String authoritativeIssuer = resolver.authorizationServerFor(AtprotoResolver.pdsEndpoint(didDoc));
        if (!expectedIssuer.equals(authoritativeIssuer)) {
            throw new AtprotoException(Reason.VERIFICATION_FAILED,
                    "Authorization server " + expectedIssuer + " is not authoritative for " + did);
        }

        String handle = verifiedHandle(did, didDoc);
        LOG.debugf("AT Protocol identity verified: did=%s handle=%s", did, handle);

        BrokeredIdentityContext identity = new BrokeredIdentityContext(did, getConfig());
        identity.setIdp(this);
        identity.setUsername(handle != null ? handle : did);
        identity.setAuthenticationSession(authSession);
        return identity;
    }

    /** The handle is only trusted if it resolves back to the same DID (bidirectional check). */
    private String verifiedHandle(String did, JsonNode didDoc) {
        String claimed = AtprotoResolver.claimedHandle(didDoc);
        if (claimed == null) {
            return null;
        }
        try {
            return did.equals(resolver.resolveHandle(claimed)) ? claimed : null;
        } catch (AtprotoException e) {
            return null;
        }
    }

    /**
     * Keeps the link's username (the handle, shown in the account console and the {@code atproto_handle} claim) up
     * to date on every login. Keycloak itself only does it in the "force" sync mode.
     */
    @Override
    public void updateBrokeredUser(KeycloakSession session, RealmModel realm, UserModel user,
                                   BrokeredIdentityContext context) {
        super.updateBrokeredUser(session, realm, user, context);
        FederatedIdentityModel link = session.users().getFederatedIdentity(realm, user, getConfig().getAlias());
        if (link != null && !Objects.equals(link.getUserName(), context.getUsername())) {
            session.users().updateFederatedIdentity(realm, user, new FederatedIdentityModel(
                    link.getIdentityProvider(), link.getUserId(), context.getUsername(), link.getToken()));
        }
    }

    /** Tokens are never stored (see {@link AtprotoIdentityProviderConfig#validate}). */
    @Override
    public Response retrieveToken(KeycloakSession session, FederatedIdentityModel identity) {
        return Response.status(Response.Status.BAD_REQUEST)
                .entity("{\"error\":\"The AT Protocol identity provider does not store tokens\"}")
                .type(MediaType.APPLICATION_JSON).build();
    }

    @Override
    public Response retrieveToken(KeycloakSession session, FederatedIdentityModel identity,
                                  UserSessionModel userSession, UserModel user) {
        return retrieveToken(session, identity);
    }

    String handleFormAction() {
        return AtprotoClient.endpoint(session, getConfig().getAlias()) + "/handle";
    }

    /** Logs a failed sign-in at a level matching who needs to act on it. */
    static void logFailure(AtprotoException e) {
        switch (e.reason()) {
            case MISCONFIGURED -> LOG.error("AT Protocol sign-in is misconfigured: " + e.getMessage(), e);
            case VERIFICATION_FAILED -> LOG.warn("AT Protocol sign-in refused: " + e.getMessage(), e);
            case SERVER_UNAVAILABLE, UNSUPPORTED_ACCOUNT -> LOG.infof("AT Protocol sign-in failed: %s", e.getMessage());
            default -> LOG.debugf("AT Protocol sign-in failed: %s", e.getMessage());
        }
    }
}
