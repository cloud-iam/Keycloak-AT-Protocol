<!-- TODO: banner (.github/assets/banner.png), same style as Keycloak-Personal-Access-Token -->

[![build](https://github.com/cloud-iam/Keycloak-AT-Protocol/actions/workflows/build.yml/badge.svg)](https://github.com/cloud-iam/Keycloak-AT-Protocol/actions/workflows/build.yml)
[![license](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![keycloak](https://img.shields.io/badge/Keycloak-26.8.2%2B-4d4d4d)](https://www.keycloak.org)

> [!NOTE]
> 🎄 This extension is part of the [Cloud-IAM Advent Calendar](https://www.cloud-iam.com/advent-calendar): one new
> open-source Keycloak extension every week until December 24th. Check it out for the next ones!

**Sign in to Keycloak with Bluesky, or any AT Protocol account.** Users type their handle, sign in on their own
server (bsky.social or a self-hosted PDS), and come back to Keycloak with a **verified DID**, which your apps receive
as a token claim.

```json
{
  "preferred_username": "alice.bsky.social",
  "atproto_did": "did:plc:ewvi7nxzyoun6zhxrhs64oiz",
  "atproto_handle": "alice.bsky.social"
}
```

> [!IMPORTANT]
> **Beta.** The sign-in flow follows the AT Protocol OAuth spec, with the checks described in the
> [security model](#security-model), and has been tested against Bluesky. The extension is new, though: try it on a
> test realm first, and please report anything odd.

> [!TIP]
> Don't want to run Keycloak yourself? This extension is available on [Cloud-IAM](https://www.cloud-iam.com)'s
> managed Keycloak.
<!-- TODO: confirm availability on Cloud-IAM before publishing -->

## Contents

- [Why](#why)
- [Features](#features)
- [How it works](#how-it-works)
- [Getting started](#getting-started)
  - [Installation](#installation)
  - [Setup](#setup)
  - [Try it locally](#try-it-locally)
- [Reference](#reference)
  - [Identity provider](#identity-provider)
  - [Client key](#client-key)
  - [Token claims](#token-claims)
- [Security model](#security-model)
  - [Known limits](#known-limits)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)
- [Build from source](#build-from-source)
- [Issues and contributions](#issues-and-contributions)
- [License](#license)

## Why

AT Protocol (the protocol behind Bluesky) gives every user a portable identity: a **DID** such as
`did:plc:ewvi7nxzyoun6zhxrhs64oiz`, plus a human-readable **handle** such as `alice.bsky.social` or `alice.com`.
Apps that want "Sign in with Bluesky" have to implement AT Protocol OAuth themselves, and it isn't regular OpenID Connect:

- there is **no fixed issuer**. Each user's authorization server is discovered from their handle;
- there is **no client registration**. The client is identified by the URL of a metadata document it publishes;
- there is **no ID token**. The identity is the DID returned with the access token, and it must be checked by
  resolving it back, or any server could claim any DID;
- **PAR, PKCE and DPoP** are mandatory.

Keycloak's built-in OIDC broker can't do this. This extension does, so your apps keep talking plain OIDC to
Keycloak and get the user's DID as a claim.

## Features

- **Sign in with AT Protocol**: a new identity provider type, next to Google, GitHub and others on the login page
- **Any PDS**: Bluesky-hosted and self-hosted accounts, `did:plc` and `did:web` identities, custom-domain handles
- **Verified identity**: the DID is checked against the user's own server before Keycloak trusts it, and the handle
  is shown only if it resolves back to the same DID
- **Confidential client**: Keycloak publishes its client metadata and authenticates with a key it manages as a
  realm key, so admins rotate it like any other
- **Account linking**: existing users link their AT Protocol account from Keycloak's account console
- **DID in tokens**: a protocol mapper adds `atproto_did` and `atproto_handle` to access tokens, ID tokens and
  userinfo; the handle is refreshed at each sign-in
- **Identity only**: Keycloak asks for the base `atproto` scope, which grants no access to the user's posts or data,
  and ends the session on the user's server as soon as the DID is verified
- **Themed**: the "enter your handle" page uses your realm's login theme and can be translated

## How it works

```mermaid
sequenceDiagram
    participant U as User
    participant K as Keycloak + extension
    participant P as User's PDS
    participant AS as User's authorization server
    U->>K: "Sign in with Bluesky", handle alice.bsky.social
    K->>K: handle → DID (DNS or HTTPS), DID → DID document → PDS
    K->>P: which authorization server protects you?
    K->>AS: pushed authorization request (PKCE, DPoP, client assertion)
    AS->>K: fetches Keycloak's client metadata (redirect URI, public keys)
    K-->>U: redirect to the authorization server
    U->>AS: signs in, approves
    AS-->>K: callback with code and iss
    K->>AS: token request (PKCE verifier, DPoP, client assertion)
    AS-->>K: sub = DID
    K->>K: reverse check: DID → PDS → same authorization server?
    K->>AS: revoke the tokens: Keycloak only needed the DID
    K-->>U: signed in to Keycloak, DID linked to the account
```

## Getting started

### Installation

You need:

- **Keycloak 26.8.2 or later**
- a public URL that is **`https://` on the default port 443**, such as `https://login.example.com`. AT Protocol
  identifies Keycloak by the URL of its client metadata document, and the spec forbids ports in it. Behind a reverse
  proxy, set Keycloak's [hostname](https://www.keycloak.org/server/hostname) to that public URL.
- outbound HTTPS and DNS access to the internet, to resolve handles and DIDs and reach users' servers, and an
  inbound path for those servers to fetch the client metadata

Then:

1. Download `keycloak-at-protocol-<version>.jar` from the
   [latest release](https://github.com/cloud-iam/Keycloak-AT-Protocol/releases).
2. Copy it into `$KEYCLOAK_HOME/providers/` (`/opt/keycloak/providers/` in the container image).
3. Run `kc.sh build` if you use optimized startup, then restart Keycloak.

With Docker:

```dockerfile
FROM quay.io/keycloak/keycloak:26.8.2
COPY keycloak-at-protocol-*.jar /opt/keycloak/providers/
RUN /opt/keycloak/bin/kc.sh build
```

### Setup

#### 1. Add the identity provider

In the admin console: *Identity providers* > *AT Protocol*. Choose an alias (`atproto` below) and a display
name, such as *Bluesky*, then *Add*. The button appears on the realm's login page.

The admin console also requires a *Client ID* and a *Client Secret*: enter anything, such as `not-used`. AT Protocol
has no client registration: the extension computes its client ID (the URL of its metadata document) and
authenticates with a [key it manages](#client-key).

Optionally fill in what users see on their server's consent screen: client name (defaults to the display name),
logo, terms of service and privacy policy URLs.

<!-- TODO: screenshot of the identity provider page (.github/assets/add-identity-provider.png) -->

Or in a realm export:

```json
"identityProviders": [
  {
    "alias": "atproto",
    "providerId": "atproto",
    "displayName": "Bluesky",
    "enabled": true,
    "config": { "atprotoLogoUri": "https://example.com/logo.png" }
  }
]
```

Check that `https://<keycloak>/realms/<realm>/broker/atproto/endpoint/client-metadata.json` answers from the
internet: users' servers fetch it during every sign-in.

#### 2. Add the DID to your client's tokens

*Clients* > your client > *Client scopes* > *your-client-dedicated* > *Configure a new mapper* >
**AT Protocol DID**. Choose the tokens to add the claims to.

For several clients, put the mapper in a shared client scope instead: *Client scopes* > *Create client scope*
(type *Default*), add the **AT Protocol DID** mapper to it, then add the scope to your clients.

<!-- TODO: screenshot of the mapper -->

#### 3. Decide what happens on first sign-in

The first time someone signs in with AT Protocol, Keycloak runs the realm's *First broker login* flow, as for any
identity provider. AT Protocol doesn't share an email address, so by default Keycloak asks the user for one (*Review
profile*), and offers to link to an existing account if that email is already taken. Adjust the flow, or the
provider's *First login flow override*, to your needs.

<!-- TODO: check the default first broker login experience end to end and document the recommended settings -->

### Try it locally

For development, the extension also works on **`http://127.0.0.1`** (not `localhost`): it then uses AT Protocol's
development client, which needs no public URL.

```bash
mvn package -DskipTests   # or download the jar from the releases

docker run --rm -p 127.0.0.1:8080:8080 \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  -v "$PWD"/target/keycloak-at-protocol-1.0.0-SNAPSHOT.jar:/opt/keycloak/providers/keycloak-at-protocol.jar \
  quay.io/keycloak/keycloak:26.8.2 start-dev
```

1. Open http://127.0.0.1:8080/admin (`admin` / `admin`), create a realm `demo`, and add the
   [identity provider](#1-add-the-identity-provider) with alias `atproto`.
2. Open http://127.0.0.1:8080/realms/demo/account, click the AT Protocol button and enter your Bluesky handle.
3. Approve the sign-in on Bluesky. Back in Keycloak, fill in your profile: you're signed in, and *Linked accounts*
   in the account console shows your handle.

To skip the handle form, pass the handle as `login_hint` along with `kc_idp_hint=atproto`.

## Reference

### Identity provider

| | |
|---|---|
| Provider type | `atproto` |
| Redirect URI | `{keycloak}/realms/{realm}/broker/{alias}/endpoint` |
| Client ID | `{keycloak}/realms/{realm}/broker/{alias}/endpoint/client-metadata.json` (the metadata document's URL) |
| Client authentication | `private_key_jwt`, ES256 |
| Scope requested | `atproto` (identity only) |
| Brokered user id | the DID |
| Brokered username | the verified handle, or the DID when the handle can't be verified |
| `login_hint` | used as the handle, skipping the handle form |

| Setting | Config key | Default |
|---|---|---|
| Client name | `atprotoClientName` | the display name |
| Client URI | `atprotoClientUri` | none; must be on Keycloak's host |
| Logo URI | `atprotoLogoUri` | none |
| Terms of service URI | `atprotoTosUri` | none |
| Privacy policy URI | `atprotoPolicyUri` | none |

URLs must be `https://`. *Store tokens* is refused: Keycloak revokes the tokens right after sign-in.

Handles are accepted with or without a leading `@`, in any case. They are resolved through the
`_atproto.<handle>` DNS TXT record first, then `https://<handle>/.well-known/atproto-did`.

The handle page is the `atproto-handle.ftl` template, with messages prefixed `atproto`; override either in a custom
login theme.

### Client key

On first use, the extension creates a realm key named **`atproto-<alias>`** (*Realm settings* > *Keys* >
*Providers*, type `ecdsa-generated`, P-256). It is **passive**: Keycloak never signs its own tokens with it. Every
enabled key with that name is published in the client metadata, and the one with the highest priority signs.

To rotate it, add an `ecdsa-generated` key provider with the same name, *Active* off and a higher priority, then
delete the old one once servers have refreshed the metadata (it is cached up to 5 minutes by Keycloak's headers;
servers may keep it longer). Don't make it active: it would then sign the realm's ES256 tokens too.

### Token claims

Added by the **AT Protocol DID** mapper (`atproto-did-mapper`):

| Claim | Value |
|---|---|
| `atproto_did` | the DID of the user's linked AT Protocol account |
| `atproto_handle` | its handle, as verified at the last sign-in |

The claims are read from the user's identity provider link, not copied into user attributes: when the user unlinks
their account, the next token no longer carries them. Users without a linked account get neither claim.

**Identify users by `atproto_did`**, never by `atproto_handle`: handles can change hands, DIDs don't.

## Security model

- **DID verified both ways**: after the token request, the extension resolves the returned DID to its PDS, asks that
  PDS for its authorization server, and refuses the sign-in unless it is the server that issued the token. Without
  this check, any authorization server could claim any DID
- **Same account as the handle**: the DID returned must be the one the typed handle resolved to
- **Handle verified both ways**: the handle comes from the DID document and is used only if it resolves back to
  the same DID; a handle with several DIDs in DNS is refused
- **Strict protocol checks**: PAR, PKCE (S256) and DPoP-bound tokens with server nonces; `iss` checked on the
  callback; `state` bound to the browser's Keycloak login session; the token response must grant `atproto`. A server
  whose metadata doesn't commit to these protections is refused before the user is sent to it
- **Confidential client**: Keycloak authenticates with a signed client assertion (ES256, one-minute lifetime,
  audience = the user's authorization server); the private key never leaves Keycloak's key store
- **Hardened outbound requests**: everything comes from users or their servers, so Keycloak only calls `https://`
  URLs on hosts that resolve to public addresses (no loopback, private, link-local or cloud metadata addresses),
  never follows redirects, caps responses at 256 KB and times out after 10 seconds. DIDs, handles and URLs are
  validated against the AT Protocol specs first (`did:plc` and hostname-only `did:web`; PDSs and issuers must be
  plain HTTPS origins)
- **Nothing kept**: the DPoP key and PKCE verifier live only in the login session and are deleted when used; the
  access and refresh tokens are revoked as soon as the DID is verified and are never stored
- **No leaks to the browser**: users see a short, translated message; details (URLs, server answers) go to the log
- **Least privilege**: only the `atproto` scope is requested, which gives no access to the user's data
- **One DID, one user**: Keycloak links an identity provider account to at most one user

### Known limits

> [!WARNING]
> - **Outbound requests on behalf of anonymous users**: typing a handle makes Keycloak call DNS, the handle's domain,
>   the user's PDS and authorization server, before anyone is signed in. They are filtered as described above, but
>   rate limit the login endpoints at your reverse proxy as you would for password logins.
> - **DNS rebinding**: the public-address check and the connection resolve the host separately, so a host with a
>   very short DNS TTL could switch to a private address in between. If Keycloak can reach sensitive internal
>   services, also filter its outbound traffic at the network level.
> - **Public servers only**: PDSs and authorization servers on a private network can't be used.
> - **No DNSSEC**: DNS handle resolution trusts the system resolver, as most AT Protocol clients do.

## Troubleshooting

Users see a short message; the Keycloak log has the details (`com.cloudiam` at `DEBUG` for every step).

| Message | Cause and fix |
|---|---|
| *This doesn't look like a handle* | Expected something like `alice.bsky.social` (no URL, no email) |
| *We couldn't find this handle* | Neither the `_atproto` DNS record nor `/.well-known/atproto-did` gave a DID; check the handle, or Keycloak's outbound DNS and HTTPS access |
| *Your account's server doesn't support this sign-in* | The account's DID, PDS or authorization server doesn't meet the AT Protocol OAuth requirements, or resolves to a private address; the log says which |
| *Your account's server couldn't complete the sign-in* | A server was unreachable or refused a request. `PAR failed: 400 … invalid_client` in the log usually means it couldn't fetch the client metadata: check it is reachable from the internet |
| *You signed in to a different account* | The user approved with another account than the handle they typed |
| *We couldn't verify your account* | A security check failed (issuer, DID, scope): logged as a warning |
| *Sign-in with this provider isn't set up correctly* | Keycloak's public URL isn't `https://` on port 443 (or `http://127.0.0.1` for development): fix its hostname settings |
| *Your sign-in took too long* | The Keycloak login session expired, or the browser lost its cookies: start over from the app |

## FAQ

**Does it work with Bluesky?** Yes, and with any AT Protocol server that supports OAuth, including self-hosted PDSs.

**Can my app post to Bluesky on the user's behalf?** Not yet: the extension only asks for identity, and ends the
session right after. A proxy that lets apps write to the user's repository through Keycloak is planned.
<!-- TODO: keep or drop depending on the v2 plans -->

**Why does Bluesky ask users to authorize Keycloak at every sign-in?** Keycloak revokes the session on the user's
server right after verifying the DID, since it doesn't use it; Bluesky then asks again next time.

**Can I get the user's email?** No, AT Protocol doesn't share it. Keycloak asks the user for it on first sign-in
unless you change the first broker login flow.

**Why does my Keycloak need port 443?** The AT Protocol spec forbids a port in the client ID, which is a URL on your
Keycloak. Put Keycloak behind a reverse proxy on 443 if it listens elsewhere.

**Can I use the DID as the Keycloak username?** The username is the handle when verified. Use the `atproto_did`
claim, not the username, to identify AT Protocol users in your apps.

## Build from source

Requires Java 21 and Docker (to run the integration tests):

```bash
mvn verify                          # build and run the tests
mvn package -DskipTests             # jar only: target/keycloak-at-protocol-*.jar
KEYCLOAK_VERSION=26.8.2 mvn verify  # test against a given Keycloak version
```

The integration tests run a real Keycloak with the extension, in development and production configurations, but
don't sign in to a real AT Protocol server.

## Issues and contributions

Bug reports and feature requests are welcome as [issues](https://github.com/cloud-iam/Keycloak-AT-Protocol/issues).
We don't accept pull requests for now.

Found a vulnerability? Please don't open an issue: see [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE).

---

Built and maintained by [Cloud-IAM](https://www.cloud-iam.com), managed Keycloak.
Follow us on [LinkedIn](https://www.linkedin.com/company/cloudiam) and [X](https://x.com/cloud_iam_com).
