package delivery

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"doevoe/internal/store"
)

const blockListReply = "550 5.7.1 Unfortunately, messages from [77.81.0.26] weren't sent. Please contact your Internet service provider since part of their network is on our block list (S3150)."

type syncFixture struct {
	s        *store.Store
	sync     *RelaySync
	domain   *store.Domain
	answer   RelayStatus
	err      error
	asked    []string
	notified []int64
}

// newSyncFixture makes a domain relayed through email.eu, with doevoe's own
// DNS records verified or not (which must make no difference to the sync).
func newSyncFixture(t *testing.T, verified bool) *syncFixture {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	d, _ := s.CreateDomain("example.com", "mail1", "PEM")
	s.SetDomainProvider(d.ID, store.ProviderEmailEU, "eu_secret")
	s.SetDomainVerification(d.ID, verified, verified, verified, store.Now())
	d, _ = s.GetDomain(d.ID)
	f := &syncFixture{s: s, domain: d}
	f.sync = &RelaySync{Store: s,
		Status: func(_ context.Context, key, id, rcpt string) (RelayStatus, error) {
			f.asked = append(f.asked, key+" "+id+" "+rcpt)
			return f.answer, f.err
		},
		OnPermanentFailure: func(id int64) { f.notified = append(f.notified, id) },
	}
	return f
}

// accepted queues an email and runs it through a worker whose send accepts
// it the way email.eu does, sentAgo in the past.
func (f *syncFixture) accepted(t *testing.T, sentAgo time.Duration) int64 {
	t.Helper()
	id, err := f.s.EnqueueEmail(&store.Email{DomainID: f.domain.ID, From: "a@example.com", To: "anna@outlook.test", Subject: "s", BodyText: "b"})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-sentAgo)
	if _, err := f.s.ClaimDue(10, store.Now()); err != nil {
		t.Fatal(err)
	}
	if err := f.s.MarkRelayed(id, store.FmtTime(at), "msg-1", store.FmtTime(at.Add(firstProviderCheck))); err != nil {
		t.Fatal(err)
	}
	return id
}

func (f *syncFixture) tick(t *testing.T) {
	t.Helper()
	if err := f.sync.Tick(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestRelaySyncWaitsForFirstCheck(t *testing.T) {
	f := newSyncFixture(t, true)
	f.accepted(t, 0)
	f.tick(t)
	if len(f.asked) != 0 {
		t.Fatalf("asked before the first check was due: %v", f.asked)
	}
}

func TestRelaySyncRecordsDelivery(t *testing.T) {
	f := newSyncFixture(t, true)
	id := f.accepted(t, 2*time.Minute)
	f.answer = RelayStatus{Status: "delivered"}
	f.tick(t)
	if len(f.asked) != 1 || f.asked[0] != "eu_secret msg-1 anna@outlook.test" {
		t.Fatalf("asked: %v", f.asked)
	}
	e, _ := f.s.GetEmail(id)
	if e.Status != "sent" || e.ProviderStatus != store.ProviderDelivered || e.RelayRetries != 0 {
		t.Fatalf("email: %+v", e)
	}
	f.tick(t)
	if len(f.asked) != 1 {
		t.Fatalf("a delivered email was asked about again: %v", f.asked)
	}
}

func TestRelaySyncKeepsAskingWhileOpen(t *testing.T) {
	f := newSyncFixture(t, true)
	id := f.accepted(t, 2*time.Minute)
	for _, st := range []string{"queued", "deferred"} {
		f.answer = RelayStatus{Status: st}
		f.tick(t)
		e, _ := f.s.GetEmail(id)
		if e.Status != "sent" || e.ProviderStatus != store.ProviderPending {
			t.Fatalf("%s: %+v", st, e)
		}
		if !store.ParseTime(e.ProviderCheckAt).After(time.Now()) {
			t.Fatalf("%s: next check not moved into the future: %s", st, e.ProviderCheckAt)
		}
		// make it due again for the next round
		f.s.DeferProviderCheck(id, store.FmtTime(time.Now().Add(-time.Second)))
	}
}

// A lookup that fails is not an outcome: nothing is failed, nothing resent.
func TestRelaySyncLookupErrorChangesNothing(t *testing.T) {
	f := newSyncFixture(t, true)
	id := f.accepted(t, 2*time.Minute)
	f.err = &RelayError{Status: 401, Code: "unauthorized", Message: "bad key"}
	f.tick(t)
	e, _ := f.s.GetEmail(id)
	if e.Status != "sent" || e.ProviderStatus != store.ProviderPending || len(f.notified) != 0 {
		t.Fatalf("email: %+v notified: %v", e, f.notified)
	}
}

func TestRelaySyncGivesUpWithoutFailing(t *testing.T) {
	f := newSyncFixture(t, true)
	id := f.accepted(t, providerGiveUp+time.Hour)
	f.err = errors.New("timeout")
	f.tick(t)
	e, _ := f.s.GetEmail(id)
	if e.Status != "sent" || e.ProviderStatus != store.ProviderUnknown || len(f.notified) != 0 {
		t.Fatalf("email: %+v notified: %v", e, f.notified)
	}
}

// relayWorker is a worker whose provider accepts everything, handing out
// message ids msg-2, msg-3, … and recording which route each send took.
func (f *syncFixture) relayWorker(routes *[]string) *Worker {
	n := 1
	relay := func(context.Context, *store.Email, *store.Domain) Result {
		*routes = append(*routes, "relay")
		n++
		return Result{Code: 202, ProviderID: "msg-" + string(rune('0'+n))}
	}
	direct := func(context.Context, *store.Email, *store.Domain) Result {
		*routes = append(*routes, "direct")
		return Result{Code: 250}
	}
	return &Worker{Store: f.s, Send: Route(direct, relay), OnPermanentFailure: f.sync.OnPermanentFailure}
}

// The case this exists for: the receiving server refuses email.eu's IP. The
// email goes through email.eu again 2h, 8h and 24h after each bounce, and is
// failed when the third retry bounces too. Verified DNS changes nothing:
// it never goes direct.
func TestRelaySyncRetriesThroughProviderOnSchedule(t *testing.T) {
	f := newSyncFixture(t, true)
	id := f.accepted(t, 2*time.Minute)
	f.answer = RelayStatus{Status: "bounced", Reply: blockListReply}
	var routes []string
	var deferred []int64
	f.sync.OnDeferred = func(id int64) { deferred = append(deferred, id) }
	w := f.relayWorker(&routes)
	now := time.Now()
	keys := map[string]bool{}

	for i, wait := range []time.Duration{2 * time.Hour, 8 * time.Hour, 24 * time.Hour} {
		if err := f.sync.Tick(context.Background(), now); err != nil {
			t.Fatal(err)
		}
		e, _ := f.s.GetEmail(id)
		if e.Status != "queued" || e.ProviderStatus != store.ProviderBounced || e.SentAt != "" ||
			e.RelayRetries != i+1 || e.ProviderMessageID != "" {
			t.Fatalf("retry %d: after bounce: %+v", i+1, e)
		}
		if got := store.ParseTime(e.NextAttemptAt).Sub(now.Truncate(time.Second)); got != wait {
			t.Fatalf("retry %d: scheduled in %v, want %v", i+1, got, wait)
		}
		if !strings.Contains(e.LastError, "block list") || len(f.notified) != 0 || len(deferred) != i+1 {
			t.Fatalf("retry %d: last_error %q notified %v deferred %v", i+1, e.LastError, f.notified, deferred)
		}
		// Each retry has to be a new message at the provider.
		if k := idempotencyKey(e, []byte("body")); keys[k] {
			t.Fatalf("retry %d reuses idempotency key %s", i+1, k)
		} else {
			keys[k] = true
		}

		// Not before its time…
		w.Tick(context.Background(), now.Add(wait-time.Minute))
		if len(routes) != i {
			t.Fatalf("retry %d sent early: %v", i+1, routes)
		}
		// …then through the provider again, and back under the sync.
		now = now.Add(wait)
		w.Tick(context.Background(), now)
		if len(routes) != i+1 || routes[i] != "relay" {
			t.Fatalf("retry %d: routes %v", i+1, routes)
		}
		e, _ = f.s.GetEmail(id)
		if e.Status != "sent" || e.ProviderStatus != store.ProviderPending || e.ProviderMessageID == "" {
			t.Fatalf("retry %d: after resend: %+v", i+1, e)
		}
		now = now.Add(2 * time.Minute)
	}

	// The third retry bounces as well: failed, reported, and left alone.
	if err := f.sync.Tick(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	e, _ := f.s.GetEmail(id)
	if e.Status != "failed" || len(f.notified) != 1 || f.notified[0] != id {
		t.Fatalf("after last bounce: %+v notified %v", e, f.notified)
	}
	if !strings.Contains(e.LastError, "after 3 retries") {
		t.Fatalf("last_error: %q", e.LastError)
	}
	asked := len(f.asked)
	f.sync.Tick(context.Background(), now.Add(time.Hour))
	w.Tick(context.Background(), now.Add(72*time.Hour))
	if len(f.asked) != asked || len(routes) != 3 {
		t.Fatalf("tried again after the retries ran out: asked %v routes %v", f.asked, routes)
	}
	attempts, _ := f.s.ListAttempts(id)
	if len(attempts) == 0 || attempts[0].MXHost == "" {
		t.Fatalf("attempt log: %+v", attempts)
	}
}

func TestRelaySyncRetryThatDeliversIsDone(t *testing.T) {
	f := newSyncFixture(t, false)
	id := f.accepted(t, 2*time.Minute)
	f.answer = RelayStatus{Status: "bounced", Reply: blockListReply}
	now := time.Now()
	f.sync.Tick(context.Background(), now)
	var routes []string
	now = now.Add(2 * time.Hour)
	f.relayWorker(&routes).Tick(context.Background(), now)
	f.answer = RelayStatus{Status: "delivered"}
	f.sync.Tick(context.Background(), now.Add(2*time.Minute))
	e, _ := f.s.GetEmail(id)
	if e.Status != "sent" || e.ProviderStatus != store.ProviderDelivered || e.SentAt == "" || len(f.notified) != 0 {
		t.Fatalf("email: %+v notified %v", e, f.notified)
	}
	if len(routes) != 1 || routes[0] != "relay" {
		t.Fatalf("routes: %v", routes)
	}
}

// A retry follows the domain: switched to direct in the meantime, it goes
// direct.
func TestRelaySyncRetryFollowsTheDomainsRoute(t *testing.T) {
	f := newSyncFixture(t, true)
	f.accepted(t, 2*time.Minute)
	f.answer = RelayStatus{Status: "bounced", Reply: blockListReply}
	now := time.Now()
	f.sync.Tick(context.Background(), now)
	f.s.SetDomainProvider(f.domain.ID, store.ProviderDirect, "eu_secret")
	var routes []string
	f.relayWorker(&routes).Tick(context.Background(), now.Add(2*time.Hour))
	if len(routes) != 1 || routes[0] != "direct" {
		t.Fatalf("routes: %v", routes)
	}
}

// A bounce about the address is the same every time: final, no retry.
func TestRelaySyncRealBounceIsFinal(t *testing.T) {
	f := newSyncFixture(t, true)
	id := f.accepted(t, 2*time.Minute)
	f.answer = RelayStatus{Status: "bounced", Reply: "550 5.1.1 The email account that you tried to reach does not exist."}
	f.tick(t)
	e, _ := f.s.GetEmail(id)
	if e.Status != "failed" || e.RelayRetries != 0 || len(f.notified) != 1 {
		t.Fatalf("email: %+v notified %v", e, f.notified)
	}
	if !strings.Contains(e.LastError, "does not exist") || !strings.Contains(e.LastError, "not retried") {
		t.Fatalf("last_error: %q", e.LastError)
	}
}

func TestRetryVerdict(t *testing.T) {
	cases := []struct {
		status, reply string
		want          bool
	}{
		{"bounced", blockListReply, true},
		{"bounced", "554 Your IP has a poor reputation", true},
		{"bounced", "550 5.1.1 user unknown", false},
		{"bounced", "552 5.2.2 mailbox full", false},
		{"bounced", "", false},
		{"failed", "connection timed out", true},
		{"suppressed", "hard bounce on 2026-12-01", false},
		{"suppressed", "recipient complained", false},
		{"canceled", "", false},
	}
	for _, c := range cases {
		if got, _ := retryVerdict(RelayStatus{Status: c.status, Reply: c.reply}); got != c.want {
			t.Errorf("%s %q: got %v, want %v", c.status, c.reply, got, c.want)
		}
	}
}

// An admin retry of an email the provider failed on starts over: a new
// idempotency key so the provider really sends, and its automatic retries
// back.
func TestAdminRetryAfterProviderFailureIsAFreshSend(t *testing.T) {
	f := newSyncFixture(t, false)
	id := f.accepted(t, 2*time.Minute)
	before, _ := f.s.GetEmail(id)
	f.answer = RelayStatus{Status: "bounced", Reply: "550 5.1.1 user unknown"}
	f.tick(t)
	if err := f.s.RequeueEmail(id, "", ""); err != nil {
		t.Fatal(err)
	}
	e, _ := f.s.GetEmail(id)
	if e.Status != "queued" || e.RelayRetries != 0 || e.ProviderStatus != "" || e.ProviderMessageID != "" || e.RelaySeq != 1 {
		t.Fatalf("email: %+v", e)
	}
	body := []byte("same body")
	if idempotencyKey(before, body) == idempotencyKey(e, body) {
		t.Fatal("retry would reuse the idempotency key of the bounced message")
	}
}
