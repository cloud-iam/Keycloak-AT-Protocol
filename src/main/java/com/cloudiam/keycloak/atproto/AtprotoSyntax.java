package com.cloudiam.keycloak.atproto;

import com.cloudiam.keycloak.atproto.AtprotoException.Reason;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Syntax rules from the AT Protocol specs, applied to everything that comes from users or remote servers.
 *
 * @see <a href="https://atproto.com/specs/handle">Handle spec</a>
 * @see <a href="https://atproto.com/specs/did">DID spec</a>
 * @see <a href="https://atproto.com/specs/oauth">OAuth spec</a>
 */
final class AtprotoSyntax {

    private static final Pattern HANDLE = Pattern.compile(
            "^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$");
    private static final int HANDLE_MAX_LENGTH = 253;
    /** TLDs the handle spec disallows. {@code .test} is allowed, for development. */
    private static final Set<String> DISALLOWED_TLDS = Set.of(
            "alt", "arpa", "example", "internal", "invalid", "local", "localhost", "onion");

    private static final Pattern DID_PLC = Pattern.compile("^did:plc:[a-z2-7]{24}$");
    private static final String DID_WEB_PREFIX = "did:web:";
    private static final int DID_MAX_LENGTH = 2048;

    private AtprotoSyntax() {
    }

    /** Lowercases and validates a handle typed by a user, accepting a leading {@code @}. */
    static String normalizeHandle(String input) {
        if (input == null) {
            throw new AtprotoException(Reason.INVALID_HANDLE, "No handle");
        }
        String handle = input.trim().toLowerCase(Locale.ROOT);
        if (handle.startsWith("@")) {
            handle = handle.substring(1);
        }
        if (!isValidHandle(handle)) {
            throw new AtprotoException(Reason.INVALID_HANDLE, "Invalid handle: " + input);
        }
        return handle;
    }

    /** True for a syntactically valid, already lowercased handle (or did:web hostname). */
    static boolean isValidHandle(String handle) {
        if (handle.length() > HANDLE_MAX_LENGTH || !HANDLE.matcher(handle).matches()) {
            return false;
        }
        String tld = handle.substring(handle.lastIndexOf('.') + 1);
        return !DISALLOWED_TLDS.contains(tld);
    }

    /**
     * Checks that a value is a DID this extension can resolve: {@code did:plc}, or a hostname-level {@code did:web}
     * (the only kind AT Protocol supports; ports and paths are refused).
     */
    static String requireDid(String did, Reason reason) {
        if (did == null || did.length() > DID_MAX_LENGTH) {
            throw new AtprotoException(reason, "Invalid DID");
        }
        if (DID_PLC.matcher(did).matches()) {
            return did;
        }
        if (did.startsWith(DID_WEB_PREFIX) && isValidHandle(did.substring(DID_WEB_PREFIX.length()))) {
            return did;
        }
        throw new AtprotoException(reason, "Unsupported or invalid DID: " + did);
    }

    /** {@code https://host} of a hostname-level did:web. */
    static String didWebOrigin(String did) {
        return "https://" + did.substring(DID_WEB_PREFIX.length());
    }

    /**
     * Checks that a URL is a plain HTTPS origin ({@code https://host[:port]}, optionally with a trailing slash):
     * what the specs require for PDS endpoints and authorization server issuers. Returns it without trailing slash.
     */
    static String requireHttpsOrigin(String value, String what) {
        URI uri = parse(value, what);
        String path = uri.getRawPath();
        if (!"https".equals(uri.getScheme()) || uri.getHost() == null || uri.getRawUserInfo() != null
                || uri.getRawQuery() != null || uri.getRawFragment() != null
                || !(path == null || path.isEmpty() || path.equals("/"))) {
            throw new AtprotoException(Reason.UNSUPPORTED_ACCOUNT, what + " is not an HTTPS origin: " + value);
        }
        return value.endsWith("/") ? value.substring(0, value.length() - 1) : value;
    }

    /** Checks that a URL is an absolute HTTPS URL without credentials or fragment, such as an OAuth endpoint. */
    static String requireHttpsUrl(String value, String what) {
        URI uri = parse(value, what);
        if (!"https".equals(uri.getScheme()) || uri.getHost() == null || uri.getRawUserInfo() != null
                || uri.getRawFragment() != null) {
            throw new AtprotoException(Reason.UNSUPPORTED_ACCOUNT, what + " is not an HTTPS URL: " + value);
        }
        return value;
    }

    private static URI parse(String value, String what) {
        if (value == null || value.isEmpty()) {
            throw new AtprotoException(Reason.UNSUPPORTED_ACCOUNT, "Missing " + what);
        }
        try {
            return new URI(value);
        } catch (URISyntaxException e) {
            throw new AtprotoException(Reason.UNSUPPORTED_ACCOUNT, "Invalid " + what + ": " + value, e);
        }
    }
}
