package com.cloudiam.keycloak.atproto;

/**
 * A failed AT Protocol sign-in.
 * <p>
 * The exception message is a detail for the Keycloak log: it can contain URLs and values coming from remote servers.
 * Users only ever see the localized message of the {@link Reason}.
 */
public class AtprotoException extends RuntimeException {

    public enum Reason {
        /** The text typed is not a handle. */
        INVALID_HANDLE("atprotoInvalidHandle"),
        /** The handle doesn't resolve to a DID. */
        HANDLE_NOT_FOUND("atprotoHandleNotFound"),
        /** The account's DID, PDS or authorization server doesn't meet the AT Protocol OAuth requirements. */
        UNSUPPORTED_ACCOUNT("atprotoUnsupportedAccount"),
        /** A server couldn't be reached or answered with an error. */
        SERVER_UNAVAILABLE("atprotoServerUnavailable"),
        /** The user signed in to another account than the handle they typed. */
        WRONG_ACCOUNT("atprotoWrongAccount"),
        /** A security check on the authorization response failed. */
        VERIFICATION_FAILED("atprotoVerificationFailed"),
        /** Keycloak isn't set up in a way AT Protocol OAuth can work with (see the log). */
        MISCONFIGURED("atprotoMisconfigured");

        private final String messageKey;

        Reason(String messageKey) {
            this.messageKey = messageKey;
        }

        /** Key of the user-facing message, in the extension's theme messages. */
        public String messageKey() {
            return messageKey;
        }
    }

    private final Reason reason;

    public AtprotoException(Reason reason, String detail) {
        super(detail);
        this.reason = reason;
    }

    public AtprotoException(Reason reason, String detail, Throwable cause) {
        super(detail, cause);
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
