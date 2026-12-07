package delivery

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"doevoe/internal/store"

	"github.com/emersion/go-smtp"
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
// DNS records verified or not — the fallback gate.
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
	if e.Status != "sent" || e.ProviderStatus != store.ProviderDelivered || e.Fallback {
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

// The case this exists for: the receiving server refuses email.eu's IP.
// doevoe sends it itself, and whatever that ends in is final.
func TestRelaySyncFallsBackWhenSenderIsBlocked(t *testing.T) {
	f := newSyncFixture(t, true)
	id := f.accepted(t, 2*time.Minute)
	f.answer = RelayStatus{Status: "bounced", Reply: blockListReply}
	f.tick(t)

	e, _ := f.s.GetEmail(id)
	if e.Status != "queued" || !e.Fallback || e.ProviderStatus != store.ProviderBounced || e.SentAt != "" {
		t.Fatalf("after bounce: %+v", e)
	}
	if !strings.Contains(e.LastError, "block list") || len(f.notified) != 0 {
		t.Fatalf("last_error %q notified %v", e.LastError, f.notified)
	}
	attempts, _ := f.s.ListAttempts(id)
	if len(attempts) != 1 || attempts[0].SMTPCode != 550 || attempts[0].MXHost != "email.eu" {
		t.Fatalf("attempt log: %+v", attempts)
	}

	// The worker now takes it — and Route must send it direct, never relay.
	var routes []string
	mk := func(name string, res Result) SendFunc {
		return func(context.Context, *store.Email, *store.Domain) Result { routes = append(routes, name); return res }
	}
	perm := Result{Code: 550, Err: &smtp.SMTPError{Code: 550, Message: "no such user"}}
	w := &Worker{Store: f.s, Send: Route(mk("direct", perm), mk("relay", Result{Code: 202, ProviderID: "msg-2"})),
		OnPermanentFailure: f.sync.OnPermanentFailure}
	if err := w.Tick(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(routes) != 1 || routes[0] != "direct" {
		t.Fatalf("routes: %v", routes)
	}
	e, _ = f.s.GetEmail(id)
	if e.Status != "failed" || len(f.notified) != 1 || f.notified[0] != id {
		t.Fatalf("after direct bounce: %+v notified %v", e, f.notified)
	}

	// Bounced on both routes: nothing asks or sends again.
	asked := len(f.asked)
	f.tick(t)
	w.Tick(context.Background(), time.Now().Add(48*time.Hour))
	if len(f.asked) != asked || len(routes) != 1 {
		t.Fatalf("tried again after the fallback bounced: asked %v routes %v", f.asked, routes)
	}
}

func TestRelaySyncFallbackDelivers(t *testing.T) {
	f := newSyncFixture(t, true)
	id := f.accepted(t, 2*time.Minute)
	f.answer = RelayStatus{Status: "bounced", Reply: blockListReply}
	f.tick(t)
	direct := func(context.Context, *store.Email, *store.Domain) Result {
		return Result{Code: 250, Response: "accepted"}
	}
	relay := func(context.Context, *store.Email, *store.Domain) Result {
		t.Error("fallback email went to the provider again")
		return Result{}
	}
	w := &Worker{Store: f.s, Send: Route(direct, relay)}
	w.Tick(context.Background(), time.Now())
	e, _ := f.s.GetEmail(id)
	if e.Status != "sent" || !e.Fallback || e.ProviderStatus != store.ProviderBounced || e.SentAt == "" {
		t.Fatalf("email: %+v", e)
	}
	asked := len(f.asked)
	f.tick(t)
	if len(f.asked) != asked {
		t.Fatal("a directly delivered fallback was asked about at the provider")
	}
}

// Without doevoe's own DNS records a direct send would fail SPF and DKIM, so
// there is no fallback: failed, and the admin hears about it.
func TestRelaySyncNoFallbackWithoutVerifiedDNS(t *testing.T) {
	f := newSyncFixture(t, false)
	id := f.accepted(t, 2*time.Minute)
	f.answer = RelayStatus{Status: "bounced", Reply: blockListReply}
	f.tick(t)
	e, _ := f.s.GetEmail(id)
	if e.Status != "failed" || e.Fallback || e.ProviderStatus != store.ProviderBounced {
		t.Fatalf("email: %+v", e)
	}
	if !strings.Contains(e.LastError, "aren't verified") || len(f.notified) != 1 {
		t.Fatalf("last_error %q notified %v", e.LastError, f.notified)
	}
	f.tick(t)
	if len(f.notified) != 1 {
		t.Fatalf("notified twice: %v", f.notified)
	}
}

// A bounce about the address is the same whoever sends: final, no fallback.
func TestRelaySyncRealBounceIsFinal(t *testing.T) {
	f := newSyncFixture(t, true)
	id := f.accepted(t, 2*time.Minute)
	f.answer = RelayStatus{Status: "bounced", Reply: "550 5.1.1 The email account that you tried to reach does not exist."}
	f.tick(t)
	e, _ := f.s.GetEmail(id)
	if e.Status != "failed" || e.Fallback || len(f.notified) != 1 {
		t.Fatalf("email: %+v notified %v", e, f.notified)
	}
	if !strings.Contains(e.LastError, "does not exist") || !strings.Contains(e.LastError, "not retried") {
		t.Fatalf("last_error: %q", e.LastError)
	}
}

func TestFallbackVerdict(t *testing.T) {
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
		{"suppressed", "hard bounce on 2026-12-01", true},
		{"suppressed", "recipient complained", false},
		{"canceled", "", false},
	}
	for _, c := range cases {
		if got, _ := fallbackVerdict(RelayStatus{Status: c.status, Reply: c.reply}); got != c.want {
			t.Errorf("%s %q: got %v, want %v", c.status, c.reply, got, c.want)
		}
	}
}

// An admin retry of an email the provider failed on starts over: the domain's
// own route again, and a new idempotency key so the provider really sends.
func TestAdminRetryAfterProviderFailureIsAFreshSend(t *testing.T) {
	f := newSyncFixture(t, false)
	id := f.accepted(t, 2*time.Minute)
	before, _ := f.s.GetEmail(id)
	f.answer = RelayStatus{Status: "bounced", Reply: blockListReply}
	f.tick(t)
	if err := f.s.RequeueEmail(id, "", ""); err != nil {
		t.Fatal(err)
	}
	e, _ := f.s.GetEmail(id)
	if e.Status != "queued" || e.Fallback || e.ProviderStatus != "" || e.ProviderMessageID != "" || e.RelaySeq != 1 {
		t.Fatalf("email: %+v", e)
	}
	body := []byte("same body")
	if idempotencyKey(before, body) == idempotencyKey(e, body) {
		t.Fatal("retry would reuse the idempotency key of the bounced message")
	}
}
