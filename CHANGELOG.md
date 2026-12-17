# Changelog

Everything from v0.7.0 onwards is documented here. The entries are derived
from the release tags; earlier releases are only in the tags themselves.

## [v0.8.1] - 2026-12-17

- Dependency upgrades: connect to v1.21.1, elephant-public-api to v0.5.1,
  elephantine to v0.34.1 and mage to v0.17.2. (#1)

## [v0.8.0] - 2026-10-14

**Breaking:** the Keys client speaks the versioned procedure paths of
elephant-public-api v0.2.0, `/elephant.assets.v1.KeysService/GetSigningKeys`
and `/elephant.assets.v1.KeysService/GetVariants`, instead of
`/elephant.assets.Keys/...`. A `Provider` can only refresh against an asset
service that serves the new paths, so deploy that asset service first. The
module now requires elephant-public-api v0.2.0, whose `assets` package has
moved to `elephant/assets/v1`; a consumer that imports the old package has to
move with it. `NewProvider` and the rest of this module's API are unchanged.

## [v0.7.0] - 2026-09-11

**Breaking:** `signing.Set.VerificationKeys` is gone. It had no callers, and
it was the wrong thing to reach for: it applied one retention to every key,
while the key authority applies a per-use horizon, so a caller would have kept
publishing public keys past the close of their window. Use
`keys.VerificationKeys(set, now, policy)` from
[elephant-assets-keys](https://github.com/ttab/elephant-assets-keys) instead.

Changes:

- `CONTEXT.md` is the module's glossary: the parts of a token, the key types
  declared here, and which words belong to the asset service or to the key
  authority rather than to this module.
- CI checks that every relative link and heading anchor in the documentation
  resolves, through `mage docs:links`.
