package com.cloudiam.keycloak.atproto;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.KeyUse;
import org.jboss.logging.Logger;
import org.keycloak.component.ComponentModel;
import org.keycloak.crypto.Algorithm;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.keys.Attributes;
import org.keycloak.keys.GeneratedEcdsaKeyProviderFactory;
import org.keycloak.keys.KeyProvider;
import org.keycloak.keys.KeyProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.provider.ProviderFactory;

import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

/**
 * The keys Keycloak authenticates with to AT Protocol authorization servers ({@code private_key_jwt}).
 * <p>
 * They are ordinary realm keys ({@code ecdsa-generated}, P-256), so Keycloak stores, masks and exports them like its
 * other keys and admins rotate them under <em>Realm settings &gt; Keys</em>. They are created <b>passive</b>: never
 * used to sign Keycloak's own tokens, only found here by their name, {@code atproto-<alias>}.
 * <p>
 * Every enabled key with that name is published in the client metadata; the one with the highest priority signs.
 * To rotate, add a key with the same name and a higher priority, then delete the old one a few hours later.
 */
final class AtprotoClientKeys {

    private static final Logger LOG = Logger.getLogger(AtprotoClientKeys.class);

    private AtprotoClientKeys() {
    }

    static String componentName(String alias) {
        return "atproto-" + alias;
    }

    /** The client's keys, highest priority first; creates the first key on first use. */
    static List<ECKey> keys(KeycloakSession session, RealmModel realm, String alias) {
        List<ECKey> keys = find(session, realm, alias);
        if (keys.isEmpty()) {
            create(realm, alias);
            keys = find(session, realm, alias);
        }
        if (keys.isEmpty()) {
            throw new AtprotoException(AtprotoException.Reason.MISCONFIGURED,
                    "No enabled ES256 key named " + componentName(alias) + " in realm " + realm.getName());
        }
        return keys;
    }

    private static List<ECKey> find(KeycloakSession session, RealmModel realm, String alias) {
        String name = componentName(alias);
        return realm.getComponentsStream(realm.getId(), KeyProvider.class.getName())
                .filter(c -> name.equals(c.getName()))
                .flatMap(c -> keysOf(session, c))
                .filter(k -> k.getStatus() != null && k.getStatus().isEnabled())
                .filter(k -> Algorithm.ES256.equals(k.getAlgorithmOrDefault()))
                .filter(k -> k.getPrivateKey() instanceof ECPrivateKey && k.getPublicKey() instanceof ECPublicKey)
                .sorted(Comparator.comparingLong(KeyWrapper::getProviderPriority).reversed()
                        .thenComparing(KeyWrapper::getKid))
                .map(AtprotoClientKeys::toJwk)
                .toList();
    }

    /**
     * Loads a key component's keys from its provider. Not through {@code session.keys()}: it caches the realm's key
     * providers for the whole request, so it misses a key created in the same request, as on the very first login.
     */
    private static Stream<KeyWrapper> keysOf(KeycloakSession session, ComponentModel component) {
        ProviderFactory<KeyProvider> factory = session.getKeycloakSessionFactory()
                .getProviderFactory(KeyProvider.class, component.getProviderId());
        if (!(factory instanceof KeyProviderFactory<?> keyProviderFactory)) {
            return Stream.empty();
        }
        return keyProviderFactory.create(session, component).getKeysStream();
    }

    private static void create(RealmModel realm, String alias) {
        ComponentModel component = new ComponentModel();
        component.setName(componentName(alias));
        component.setParentId(realm.getId());
        component.setProviderId(GeneratedEcdsaKeyProviderFactory.ID);
        component.setProviderType(KeyProvider.class.getName());
        component.getConfig().putSingle(Attributes.PRIORITY_KEY, "100");
        component.getConfig().putSingle(Attributes.ENABLED_KEY, "true");
        component.getConfig().putSingle(Attributes.ACTIVE_KEY, "false");
        component.getConfig().putSingle(GeneratedEcdsaKeyProviderFactory.ECDSA_ELLIPTIC_CURVE_KEY, "P-256");
        realm.addComponentModel(component);
        LOG.infof("Created the AT Protocol client key %s in realm %s", component.getName(), realm.getName());
    }

    private static ECKey toJwk(KeyWrapper key) {
        return new ECKey.Builder(Curve.P_256, (ECPublicKey) key.getPublicKey())
                .privateKey((ECPrivateKey) key.getPrivateKey())
                .keyID(key.getKid())
                .algorithm(JWSAlgorithm.ES256)
                .keyUse(KeyUse.SIGNATURE)
                .build();
    }
}
