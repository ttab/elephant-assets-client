# elephant-assets-client

Client library for the elephant asset CDN: signing-key handling and URL
signing for URL-minting services.

The asset CDN serves signed URLs of the shape

```
{base URL}/v1/{ns}/{id}/{version}/{selector}/{variant}.{ext}?s={token}
```

where the token is an HMAC over the full asset path — a token authorizes
exactly one rendition of one asset version and selection; access control
is the minting decision itself. See the asset CDN specification in the
elephant-assets repository for the full contract.

The host is arbitrary — the client makes no assumptions about the CDN's
domain structure. The asset path always sits at the root of the host:
the base URL is just scheme, host, and optional port, and only the
`/v1/…` path is part of the signed contract.

[`CONTEXT.md`](CONTEXT.md) is the glossary: the parts of a token, the
key types this module declares, and which words belong to the asset
service or to the key authority rather than here.

## Packages

- `signing` — the token scheme itself: canonical string, MAC, `Signer`,
  crop selectors, and the signing `Key`/`Set` types. This package is the
  single source of truth for the token format; the asset service imports
  it from here and validates it against the shared edge test vectors.
- `assetsclient` (module root) — the service-facing client:
  - `Provider` fetches the signing key set and the rendition variant
    configuration from the asset service's `Keys` RPC (client
    credentials with the `asset_keys_read` scope), caches them in
    memory, and refreshes them in the background. Keys are
    pre-distributed, so signing never waits on the network.
  - `Variant.FitSize` computes rendition size hints from an asset's
    source dimensions — the asset service owns variant geometry, so
    clients never hardcode it.
  - `BuildURL` composes unsigned asset CDN URLs from address variables,
    validated against the edge grammar.
  - `URLSigner`/`SignSession` mint delivery tokens for unsigned URLs,
    one token per rendition URL, cached per signed path.

## Usage

```go
provider := assetsclient.NewProvider(endpoint, authClient)
go provider.Run(ctx)

signer := assetsclient.URLSigner{
	Keys: provider,
	TTL:  24 * time.Hour,
}

sess, err := signer.NewSession("customer-slug")
// ...
signed, err := sess.SignURL(unsignedURL)
```
