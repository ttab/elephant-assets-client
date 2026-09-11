package signing

import (
	"time"
)

// Set is the full key set for a signing service: active, upcoming, and
// not-yet-retired keys for both uses.
type Set struct {
	Keys []Key `json:"keys"`
}

// ActiveFor returns the signing key for a use at time t: the key whose
// validity window covers t, preferring the most recently opened window.
func (s *Set) ActiveFor(t time.Time, use KeyUse) (Key, bool) {
	var (
		best  Key
		found bool
	)

	for _, k := range s.Keys {
		if k.Use != use || !k.ValidAt(t) || len(k.Secret) == 0 {
			continue
		}

		if !found || k.NotBefore.After(best.NotBefore) {
			best = k
			found = true
		}
	}

	return best, found
}
