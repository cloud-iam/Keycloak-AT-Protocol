package com.cloudiam.keycloak.atproto;

import com.cloudiam.keycloak.atproto.AtprotoException.Reason;

import java.io.IOException;
import java.io.InputStream;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * The HTTP client for every request the extension makes. Most of the URLs come from users or from servers they
 * control (handles, {@code did:web} DIDs, DID documents, OAuth metadata), so by default it only talks to public
 * HTTPS hosts, never follows redirects, and caps response size and time.
 * <p>
 * Residual risk: the address check and the connection resolve the host separately, so a host with a very short DNS
 * TTL can still switch to a private address in between (DNS rebinding). Filter Keycloak's outbound traffic if that
 * matters to you.
 */
final class AtprotoHttp {

    /** Decides which URLs may be requested. */
    @FunctionalInterface
    interface UrlPolicy {
        void check(URI uri);
    }

    /** Production policy: HTTPS to hosts that only resolve to public addresses. */
    static final UrlPolicy PUBLIC_HTTPS = AtprotoHttp::requirePublicHttps;

    static final int MAX_BODY_BYTES = 256 * 1024;
    static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
    static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(10);

    // One client for the whole server: Keycloak creates identity providers per request.
    private static final HttpClient CLIENT = HttpClient.newBuilder()
            .connectTimeout(CONNECT_TIMEOUT)
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    private static final AtprotoHttp DEFAULT = new AtprotoHttp(PUBLIC_HTTPS);

    /** Response with a size-capped body. */
    record Response(int status, String body, HttpHeaders headers) {
    }

    private final UrlPolicy policy;

    AtprotoHttp(UrlPolicy policy) {
        this.policy = policy;
    }

    static AtprotoHttp defaultClient() {
        return DEFAULT;
    }

    Response get(String url) {
        URI uri = toUri(url);
        return send(HttpRequest.newBuilder(uri).GET().header("Accept", "application/json, text/plain"), uri);
    }

    Response postForm(String url, Map<String, String> form, Map<String, String> headers) {
        URI uri = toUri(url);
        HttpRequest.Builder request = HttpRequest.newBuilder(uri)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(formEncode(form)));
        headers.forEach(request::header);
        return send(request, uri);
    }

    private Response send(HttpRequest.Builder request, URI uri) {
        policy.check(uri);
        try {
            HttpResponse<InputStream> response = CLIENT.send(request.timeout(REQUEST_TIMEOUT).build(),
                    HttpResponse.BodyHandlers.ofInputStream());
            try (InputStream body = response.body()) {
                byte[] bytes = body.readNBytes(MAX_BODY_BYTES + 1);
                if (bytes.length > MAX_BODY_BYTES) {
                    throw new AtprotoException(Reason.SERVER_UNAVAILABLE, "Response from " + uri + " is too large");
                }
                return new Response(response.statusCode(), new String(bytes, StandardCharsets.UTF_8), response.headers());
            }
        } catch (IOException e) {
            throw new AtprotoException(Reason.SERVER_UNAVAILABLE, request.build().method() + " " + uri + " failed", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AtprotoException(Reason.SERVER_UNAVAILABLE, "Interrupted", e);
        }
    }

    private static URI toUri(String url) {
        try {
            return URI.create(url);
        } catch (IllegalArgumentException e) {
            throw new AtprotoException(Reason.UNSUPPORTED_ACCOUNT, "Invalid URL: " + url, e);
        }
    }

    static String formEncode(Map<String, String> form) {
        return form.entrySet().stream()
                .map(e -> encode(e.getKey()) + "=" + encode(e.getValue()))
                .collect(Collectors.joining("&"));
    }

    static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    // --- address policy ---

    static void requirePublicHttps(URI uri) {
        if (!"https".equalsIgnoreCase(uri.getScheme())) {
            throw new AtprotoException(Reason.UNSUPPORTED_ACCOUNT, "Refusing non-HTTPS URL " + uri);
        }
        String host = uri.getHost();
        if (host == null || uri.getRawUserInfo() != null) {
            throw new AtprotoException(Reason.UNSUPPORTED_ACCOUNT, "Refusing URL " + uri);
        }
        if (isIpLiteral(host)) {
            throw new AtprotoException(Reason.UNSUPPORTED_ACCOUNT, "Refusing URL with an IP address " + uri);
        }
        InetAddress[] addresses;
        try {
            addresses = InetAddress.getAllByName(host);
        } catch (UnknownHostException e) {
            throw new AtprotoException(Reason.SERVER_UNAVAILABLE, "Unknown host " + host, e);
        }
        for (InetAddress address : addresses) {
            if (!isPublic(address)) {
                throw new AtprotoException(Reason.UNSUPPORTED_ACCOUNT,
                        "Refusing " + uri + ": " + host + " resolves to non-public address " + address.getHostAddress());
            }
        }
    }

    static boolean isIpLiteral(String host) {
        return host.startsWith("[") || host.contains(":") || host.matches("^[0-9.]+$")
                // Numeric forms like 0x7f.1 or 2130706433 resolve to IPs too
                || host.toLowerCase(Locale.ROOT).matches("^(0x[0-9a-f]+|[0-9]+)(\\.(0x[0-9a-f]+|[0-9]+))*$");
    }

    /** True for addresses on the public internet: not loopback, private, link-local, shared, reserved... */
    static boolean isPublic(InetAddress address) {
        if (address.isAnyLocalAddress() || address.isLoopbackAddress() || address.isLinkLocalAddress()
                || address.isSiteLocalAddress() || address.isMulticastAddress()) {
            return false;
        }
        byte[] b = address.getAddress();
        if (address instanceof Inet4Address) {
            return isPublicIpv4(b);
        }
        if (address instanceof Inet6Address) {
            int first = b[0] & 0xff;
            int second = b[1] & 0xff;
            if ((first & 0xfe) == 0xfc) {
                return false; // fc00::/7 unique local
            }
            if (first == 0xfe && (second & 0xc0) == 0xc0) {
                return false; // fec0::/10 deprecated site-local
            }
            if (first == 0x20 && second == 0x01 && (b[2] & 0xff) == 0x0d && (b[3] & 0xff) == 0xb8) {
                return false; // 2001:db8::/32 documentation
            }
            if (first == 0x20 && second == 0x01 && b[2] == 0 && b[3] == 0) {
                return false; // 2001::/32 Teredo
            }
            if (first == 0x20 && second == 0x02) {
                // 2002::/16 6to4: check the embedded IPv4 address
                return isPublicIpv4(new byte[]{b[2], b[3], b[4], b[5]});
            }
            if (first == 0x00 && second == 0x64 && (b[2] & 0xff) == 0xff && (b[3] & 0xff) == 0x9b) {
                // 64:ff9b::/96 NAT64: check the embedded IPv4 address
                return isPublicIpv4(new byte[]{b[12], b[13], b[14], b[15]});
            }
            boolean ipv4Compatible = true; // ::/96, deprecated IPv4-compatible addresses
            for (int i = 0; i < 12; i++) {
                ipv4Compatible &= b[i] == 0;
            }
            return !ipv4Compatible;
        }
        return false;
    }

    private static boolean isPublicIpv4(byte[] b) {
        int a0 = b[0] & 0xff;
        int a1 = b[1] & 0xff;
        int a2 = b[2] & 0xff;
        return !(a0 == 0                                      // 0.0.0.0/8
                || a0 == 10                                   // 10.0.0.0/8
                || a0 == 127                                  // loopback
                || (a0 == 100 && (a1 & 0xc0) == 64)           // 100.64.0.0/10 shared (CGNAT)
                || (a0 == 169 && a1 == 254)                   // link-local, cloud metadata
                || (a0 == 172 && (a1 & 0xf0) == 16)           // 172.16.0.0/12
                || (a0 == 192 && a1 == 0 && a2 == 0)          // 192.0.0.0/24 IETF
                || (a0 == 192 && a1 == 0 && a2 == 2)          // TEST-NET-1
                || (a0 == 192 && a1 == 88 && a2 == 99)        // 6to4 relay
                || (a0 == 192 && a1 == 168)                   // 192.168.0.0/16
                || (a0 == 198 && (a1 == 18 || a1 == 19))      // benchmarking
                || (a0 == 198 && a1 == 51 && a2 == 100)       // TEST-NET-2
                || (a0 == 203 && a1 == 0 && a2 == 113)        // TEST-NET-3
                || a0 >= 224);                                // multicast, reserved, broadcast
    }
}
