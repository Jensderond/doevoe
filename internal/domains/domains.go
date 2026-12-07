// Package domains holds domain lifecycle logic shared by the admin UI, the
// hourly DNS recheck loop, and the MCP server: creation (with DKIM keypair
// generation) and verification (with the indeterminate-result guard).
package domains

import (
	"context"
	"errors"
	"log/slog"
	"strings"

	"doevoe/internal/dkimkeys"
	"doevoe/internal/dnscheck"
	"doevoe/internal/store"
)

var ErrInvalidName = errors.New("invalid domain name")

var (
	ErrInvalidProvider = errors.New("unknown delivery provider")
	ErrProviderKey     = errors.New("an API key is required to send through a provider")
)

// CheckFunc matches the closure main.go builds around dnscheck.Check.
type CheckFunc func(context.Context, *store.Domain) dnscheck.Result

// Create lowercases and validates name, generates a fresh DKIM keypair, and
// inserts the domain with the default "mail1" selector. A duplicate name
// surfaces as the store's UNIQUE-constraint error.
func Create(st *store.Store, name string) (*store.Domain, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || strings.ContainsAny(name, " /@") {
		return nil, ErrInvalidName
	}
	priv, _, err := dkimkeys.Generate()
	if err != nil {
		return nil, err
	}
	return st.CreateDomain(name, "mail1", priv)
}

// Verify runs check and persists the result — unless it is indeterminate.
// A transient resolver failure is not a genuine "record missing" answer:
// persisting it would flip an already-verified domain to unverified (and
// fail-close its sends with 403) on a mere DNS blip, so the write is
// skipped and persisted is false. This is the single home of that rule;
// do not re-implement it at call sites.
func Verify(ctx context.Context, st *store.Store, check CheckFunc, d *store.Domain) (dnscheck.Result, bool, error) {
	res := check(ctx, d)
	if res.Indeterminate {
		slog.Warn("dns verification indeterminate; not persisting", "domain", d.Name)
		return res, false, nil
	}
	if err := st.SetDomainVerification(d.ID, res.SPF.OK, res.DKIM.OK, res.DMARC.OK, store.Now()); err != nil {
		return res, false, err
	}
	return res, true, nil
}

// VerifyNotify is Verify plus a transition callback: onChange (optional) is
// called with the domain's new state when a persisted check flipped
// d.Verified(). An indeterminate check persists nothing and so can never
// report a change — the same guard that keeps a DNS blip from failing sends
// keeps it from firing a "domain unverified" webhook. d is updated in place
// to the persisted flags before the callback, so the callback sees which of
// the three records moved.
func VerifyNotify(ctx context.Context, st *store.Store, check CheckFunc, d *store.Domain,
	onChange func(d *store.Domain, verified bool)) (dnscheck.Result, bool, error) {
	was := d.Verified()
	res, persisted, err := Verify(ctx, st, check, d)
	if persisted {
		d.SPFVerified, d.DKIMVerified, d.DMARCVerified = res.SPF.OK, res.DKIM.OK, res.DMARC.OK
		if onChange != nil && d.Verified() != was {
			onChange(d, d.Verified())
		}
	}
	return res, persisted, err
}

// SetProvider switches how d's mail is delivered. An empty apiKey keeps the
// key already stored, so the admin form never has to echo the secret back to
// re-save it. Choosing a provider without any key (new or stored) is refused
// here rather than accepted and failed later: with no key every send would be
// a 403 at the API, which is a worse place to find out.
func SetProvider(st *store.Store, d *store.Domain, provider, apiKey string) error {
	apiKey = strings.TrimSpace(apiKey)
	// The key is sent as an Authorization header value on every attempt.
	if strings.ContainsFunc(apiKey, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return ErrProviderKey
	}
	if apiKey == "" {
		apiKey = d.ProviderAPIKey
	}
	switch provider {
	case store.ProviderDirect:
	case store.ProviderEmailEU:
		if apiKey == "" {
			return ErrProviderKey
		}
	default:
		return ErrInvalidProvider
	}
	return st.SetDomainProvider(d.ID, provider, apiKey)
}
