// Package assetsclient provides client-side access to the elephant asset
// service: fetching and caching the asset CDN signing keys and delivery
// configuration, and building and signing asset CDN URLs.
//
// Keys are pre-distributed by the asset service — upcoming keys are
// published well before their validity window opens — so a caller that
// keeps a Provider running signs entirely from the in-memory key set,
// with no network calls in the signing path.
package assetsclient

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/ttab/elephant-assets-client/signing"
	assetsv1 "github.com/ttab/elephant-public-api/elephant/assets/v1"
	"github.com/ttab/elephant-public-api/elephant/assets/v1/assetsv1connect"
	"github.com/ttab/elephantine/rpc"
)

// ScopeKeysRead is the access token scope that grants the key and
// variant fetch RPCs.
const ScopeKeysRead = "asset_keys_read"

// DefaultRefreshInterval is the default refresh interval. Keys are
// pre-distributed weeks before rotation and variant configuration rarely
// changes, so refreshes are not time-critical.
const DefaultRefreshInterval = 15 * time.Minute

// ProviderOption configures a Provider.
type ProviderOption func(p *Provider)

// WithRefreshInterval sets the background refresh interval used by Run.
func WithRefreshInterval(d time.Duration) ProviderOption {
	return func(p *Provider) {
		p.interval = d
	}
}

// WithLogger sets the logger used for background refresh failures.
func WithLogger(log *slog.Logger) ProviderOption {
	return func(p *Provider) {
		p.log = log
	}
}

// WithRefreshObserver registers a function that is called with the
// outcome of every refresh attempt: nil on success, the error on
// failure. Intended for metrics, so that an alert can fire when
// refreshes start failing on a running instance before signing
// degrades.
func WithRefreshObserver(fn func(error)) ProviderOption {
	return func(p *Provider) {
		p.observer = fn
	}
}

// Provider fetches and caches the signing key set and the rendition
// variant configuration from the asset service's Keys RPC. Use Run to
// keep them refreshed in the background, ActiveSigner to get a signer
// for the key that is currently active, and Variant to look up variant
// geometry.
type Provider struct {
	client   assetsv1connect.KeysServiceClient
	log      *slog.Logger
	interval time.Duration
	observer func(error)

	mu       sync.RWMutex
	set      signing.Set
	variants map[string]Variant
	classes  map[string]Class
}

// NewProvider creates a provider talking to the asset service at
// endpoint, which is the base URL of the server and not a per-service
// path. The HTTP client must authenticate the requests (normal client
// credentials with the "asset_keys_read" scope), e.g. an
// oauth2.NewClient wrapping a client credentials token source.
func NewProvider(
	endpoint string, client *http.Client, opts ...ProviderOption,
) *Provider {
	p := Provider{
		client:   assetsv1connect.NewKeysServiceClient(client, endpoint),
		log:      slog.New(slog.DiscardHandler),
		interval: DefaultRefreshInterval,
	}

	for _, opt := range opts {
		opt(&p)
	}

	return &p
}

// Refresh fetches the current key set and variant configuration and
// replaces the cached state. The refresh observer, when registered, is
// notified of the outcome.
func (p *Provider) Refresh(ctx context.Context) error {
	err := p.refresh(ctx)

	if p.observer != nil {
		p.observer(err)
	}

	return err
}

func (p *Provider) refresh(ctx context.Context) error {
	res, err := p.client.GetSigningKeys(ctx,
		connect.NewRequest(&assetsv1.GetSigningKeysRequest{}))
	if err != nil {
		return fmt.Errorf("fetch signing keys: %w", err)
	}

	set := signing.Set{
		Keys: make([]signing.Key, 0, len(res.Msg.Keys)),
	}

	for _, k := range res.Msg.Keys {
		secret, err := hex.DecodeString(k.Secret)
		if err != nil {
			return fmt.Errorf("decode secret of key %q: %w",
				k.Kid, err)
		}

		set.Keys = append(set.Keys, signing.Key{
			KID:       k.Kid,
			Secret:    secret,
			NotBefore: time.Unix(k.NotBefore, 0),
			NotAfter:  time.Unix(k.NotAfter, 0),
			Use:       signing.KeyUse(k.Use),
		})
	}

	variants, classes, err := p.fetchVariants(ctx)
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.set = set
	p.variants = variants
	p.classes = classes
	p.mu.Unlock()

	return nil
}

// fetchVariants loads the variant and class configuration. An asset
// service that predates the GetVariants RPC yields empty maps rather
// than an error, so that key fetching (and with it URL signing) keeps
// working against older deployments.
func (p *Provider) fetchVariants(
	ctx context.Context,
) (map[string]Variant, map[string]Class, error) {
	res, err := p.client.GetVariants(ctx,
		connect.NewRequest(&assetsv1.GetVariantsRequest{}))

	if rpc.IsCode(err, connect.CodeUnimplemented) {
		p.log.WarnContext(ctx,
			"asset service does not serve variants, no size hints available")

		return map[string]Variant{}, map[string]Class{}, nil
	}

	if err != nil {
		return nil, nil, fmt.Errorf("fetch variants: %w", err)
	}

	variants := make(map[string]Variant, len(res.Msg.Variants))

	for _, v := range res.Msg.Variants {
		variants[v.Name] = Variant{
			Name:    v.Name,
			Kind:    v.Kind,
			Max:     int(v.Max),
			Width:   int(v.Width),
			Height:  int(v.Height),
			Fit:     v.Fit,
			Public:  v.Public,
			Classes: v.Classes,
		}
	}

	classes := make(map[string]Class, len(res.Msg.Classes))

	for _, c := range res.Msg.Classes {
		classes[c.Name] = Class{
			Name:   c.Name,
			Public: c.Public,
		}
	}

	return variants, classes, nil
}

// Run fetches the key set and variant configuration and keeps them
// refreshed until the context is cancelled. The initial fetch is retried
// with backoff; later refresh failures are logged and retried on the
// next interval, since the cached state (which includes pre-distributed
// upcoming keys) stays usable.
func (p *Provider) Run(ctx context.Context) error {
	backoff := time.Second

	for {
		err := p.Refresh(ctx)
		if err == nil {
			break
		}

		p.log.WarnContext(ctx, "fetch asset signing keys",
			"err", err,
			"retry_in", backoff)

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}

		backoff = min(2*backoff, time.Minute)
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(jitter(p.interval)):
		}

		err := p.Refresh(ctx)
		if err != nil {
			p.log.WarnContext(ctx, "refresh asset signing keys",
				"err", err)
		}
	}
}

// jitter spreads an interval ±10% so that co-deployed instances don't
// synchronize their refresh calls.
func jitter(d time.Duration) time.Duration {
	spread := d / 5
	if spread <= 0 {
		return d
	}

	//nolint:gosec // G404: refresh jitter is not security-sensitive.
	return d - spread/2 + rand.N(spread)
}

// ActiveSigner returns a signer for the delivery or public key whose
// validity window covers t, or false when the set has no such key (not
// yet fetched, or a key set gap).
func (p *Provider) ActiveSigner(
	t time.Time, use signing.KeyUse,
) (*signing.Signer, bool) {
	p.mu.RLock()
	key, ok := p.set.ActiveFor(t, use)
	p.mu.RUnlock()

	if !ok {
		return nil, false
	}

	return key.Signer(), true
}

// Variant returns the named rendition variant, or false when it isn't
// configured (or the variant configuration hasn't been fetched).
func (p *Provider) Variant(name string) (Variant, bool) {
	p.mu.RLock()
	v, ok := p.variants[name]
	p.mu.RUnlock()

	return v, ok
}

// Class returns the named rendition class, or false when it isn't
// configured (or the configuration hasn't been fetched).
func (p *Provider) Class(name string) (Class, bool) {
	p.mu.RLock()
	c, ok := p.classes[name]
	p.mu.RUnlock()

	return c, ok
}

// Rendition resolves a variant name — bare or class-suffixed
// ({variant}-{class}) — against the fetched configuration. See
// ResolveRendition.
func (p *Provider) Rendition(name string) (Rendition, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	return ResolveRendition(p.variants, p.classes, name)
}

// Variants returns the configured rendition variants.
func (p *Provider) Variants() []Variant {
	p.mu.RLock()
	defer p.mu.RUnlock()

	list := make([]Variant, 0, len(p.variants))

	for _, v := range p.variants {
		list = append(list, v)
	}

	return list
}
