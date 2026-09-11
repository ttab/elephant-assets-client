# Elephant Assets Client

The library both ends of a signed asset URL are built from: the token scheme
itself, and the client surface a URL-minting service uses to fetch signing
keys and rendition configuration from the asset service. **It is the single
source of truth for the token format** — the asset service, its edge test
vectors, the key authority and every minting service compute tokens from this
one implementation, which is the only reason a signer and the edge cannot
disagree about what a token says.

The words below are the ones this module declares: the token's parts, the key
types, and its own client surface. It does not own what a token *addresses* —
asset, namespace, version, selector, variant, class, rendition, audience,
public, edge — nor the key *lifecycle*: rotation, retirement, storage and the
edge sync. See [Neighbouring glossaries](#neighbouring-glossaries).

## The token

The token itself — the `?s=` query value, and what it authorizes — is defined
in
[elephant-assets' glossary](https://github.com/ttab/elephant-assets/blob/main/CONTEXT.md#access).
These are its parts.

**Canonical string**:
The newline-joined token version, signed path, expiry and audience that the
MAC covers. It is never transmitted: signer and edge each build their own, and
**a token verifies only because both build it identically** — which is why the
construction lives in one package rather than in each service.
_Avoid_: signing string, string-to-sign, message, payload.

**MAC**:
The HMAC-SHA256 of the canonical string under the signing key's secret,
base64url without padding, carried as the token's last field.
_Avoid_: signature, hash, digest, checksum.

**Signed path**:
The `/v1/{ns}/{id}/{version}/{selector}/{variant}.{ext}` that the canonical
string covers, and the whole of what a token is bound to. The host is not
part of it, so **the same token is valid on any host serving the CDN**, and
neither are query parameters other than `s`.
_Avoid_: URL (a URL carries a token; a path is what is signed), asset path,
signed URL.

**Expiry** (`exp`):
The unix second at which a token stops verifying, or `0` (`ExpNever`) for a
permanent token — which only a public-use key may sign. It is not the key's
window: the key is expected to outlive the tokens signed under it.
_Avoid_: TTL (that is the lifetime a signer applies to arrive at an exp),
lifetime, validity window (that is a key's).

**Token version**:
The `1` leading both the canonical string and the token, versioning the claim
tuple and the canonical construction. It is not the `/v1/` in the path, which
versions the URL contract; the two move independently and currently read the
same.
_Avoid_: URL version, API version, spec version.

## Keys

The key types are declared here so that signer, key authority and edge
verifier share one key-selection implementation. Everything that *changes* a
key set over time is the key authority's — see
[elephant-assets-keys](https://github.com/ttab/elephant-assets-keys/blob/main/CONTEXT.md).

**Key set**:
Every key a signing service holds: active, upcoming and not-yet-retired, both
uses together. It is fetched whole and replaced whole.
_Avoid_: keyring, key list, keystore.

**Signing key**:
One HMAC secret with a kid, a validity window and a use. Symmetric — the same
secret mints a token and verifies it.
_Avoid_: certificate, key pair, and above all *private key*: there is no
public half.

**Kid**:
The key identifier a token carries, so that a verifier picks the key instead
of trying all of them. Its format, and the rule that one is never
reallocated, belong to the key authority.
_Avoid_: key id (write it *kid*, the way the token spells it), key name, key
version.

**Secret**:
The raw bytes of a signing key. Base64url in JSON, hex in the key RPC and in
the edge key store.
_Avoid_: password, token, hash.

**Key use**:
Whether a key signs ordinary expiring URLs (`delivery`) or permanent ones
(`public`). It is embedded in the kid, and **only a public-use key may sign an
`exp=0` token**.
_Avoid_: key type, key role, key class.

**Public key**:
A key whose use is `public`.
_Local sense_: **not** the public half of an asymmetric pair — its material is
as secret as any other key here. "Public" describes the renditions the URLs it
signs may reach, not who may hold the key.
_Avoid_: anything asymmetric; say *public-use key* wherever the sentence could
be misread.

**Validity window**:
A key's `not_before`/`not_after` pair. Signers select on it, and it says
nothing about a token's expiry — except for a permanent token, which dies with
its key's window.
_Avoid_: expiry, TTL, lifetime.

**Active key**:
The key a signer must use right now for a use: the one whose window covers the
moment, preferring the most recently opened window (`Set.ActiveFor`).
_Avoid_: current key, latest key, newest key.

**Verification key**:
A key that has to be accepted at a given moment. **Deliberately a wider set
than the active key**: it includes keys no signer has reached for yet, and
retired keys whose tokens are still live. Which keys those are at a given
moment is the key authority's call rather than this module's, since the
horizon differs per use: see `keys.VerificationKeys` in
[elephant-assets-keys](https://github.com/ttab/elephant-assets-keys/blob/main/CONTEXT.md#rotation).
_Avoid_: valid key, published key (publishing is the act, not the key).

## The client

**Provider**:
The cached view of the asset service's key set and rendition configuration,
refreshed in the background. Because keys are pre-distributed — published well
before their window opens — **a running provider signs entirely from memory,
and a failed refresh costs nothing until the next rotation**.
_Avoid_: client, cache, keyring, key manager.

**Refresh**:
One fetch of the key set and the rendition configuration, replacing the cached
state wholesale. A failure keeps the previous state rather than emptying it.
_Avoid_: sync (that is the edge key store reconciliation, and it is the key
authority's word), poll, reload.

**Key source**:
The role a signer needs filled: something that hands out a signer for the
active key of a use (`KeysSource`). A provider fills it in a service; a static
set fills it in a test.
_Avoid_: key store, key provider (`Provider` is one implementation of the
role, not the role).

**Signing session**:
Signing bound to one audience and one expiry, caching a token per signed path.
One session belongs to one unit of work — rendering one document, say — and is
not safe for concurrent use.
_Avoid_: batch, context, signer (a signer is bound to a key, a session to an
audience).

**Rendition resolution**:
Turning a requested variant name into a base variant plus an optional class,
splitting `{variant}-{class}` at the last hyphen. **It mirrors the asset
service's own resolution**, so a name that resolves here resolves the same way
at the edge; a client that split differently would mint URLs the edge rejects.
_Avoid_: variant lookup, variant parsing.

**Size hint**:
The pixel dimensions a rendition will have, computed from the asset's source
dimensions and the variant's geometry (`FitSize`, `SelectorSize`). A hint
because it is arithmetic over configuration the asset service owns, not a
measurement of bytes that exist — the rendition may never have been generated.
_Avoid_: dimensions, image size, actual size.

## Neighbouring glossaries

- [elephant-assets](https://github.com/ttab/elephant-assets/blob/main/CONTEXT.md)
  — the asset CDN's origin service, and the authority for everything a token
  addresses: asset, namespace, version, selector, soft crop, focus point,
  variant, class, format, rendition, original, public, token, audience, pin,
  take-down, edge, origin. It implements the `assets` service this module's
  RPCs call, so its words are the ones to reach for first.
- [elephant-assets-keys](https://github.com/ttab/elephant-assets-keys/blob/main/CONTEXT.md)
  — the key authority that rotates the `Set` declared here: rotation, policy,
  retention, successor, pre-distribution, retirement, tombstone, store,
  key-encryption key, edge key store, entry, ownership rule, sync.
- `elephant-public-api` declares protobuf and connect clients for several
  services and owns no domain of its own; the `assets` package it carries is
  elephant-assets'.
- `elephantine` and `connect` carry no domain vocabulary.

## Known exceptions

Shipped identifiers that disagree with the terms above. They are bound by
consumers and are not rename candidates.

| Identifier | Term it disagrees with |
|---|---|
| Root package `assetsclient` in module `elephant-assets-client` | The import binds `assetsclient`; the module is named for the repository. |
| `TokenVersion` `"1"` and the `/v1/` path prefix | Two independently versioned things that currently read the same — see *Token version*. |
| `KeysSource`, and `URLSigner.Keys` | It hands out a signer for the active key, never key material. |
| `Secret.Hex` | The edge key store's encoding, on a type that is otherwise transport-agnostic. |
