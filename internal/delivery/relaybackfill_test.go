package delivery

import (
	"context"
	"net/http"
	"testing"
	"time"

	"doevoe/internal/store"
)

// sentBeforeSync leaves an email the way the worker did before the status
// sync existed: plain 'sent', the provider's id only in the attempt log.
func (f *syncFixture) sentBeforeSync(t *testing.T, response string, sentAgo time.Duration) int64 {
	t.Helper()
	id, err := f.s.EnqueueEmail(&store.Email{DomainID: f.domain.ID, From: "a@example.com", To: "anna@outlook.test", Subject: "s", BodyText: "b"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.ClaimDue(10, store.Now()); err != nil {
		t.Fatal(err)
	}
	if err := f.s.RecordAttempt(id, 1, 202, "send.email.eu", response, 5); err != nil {
		t.Fatal(err)
	}
	if err := f.s.MarkSent(id, store.FmtTime(time.Now().Add(-sentAgo))); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestAcceptedIDReadsWhatSendLogs(t *testing.T) {
	for _, body := range []string{`{"id":"msg_abc123"}`, `{"id":"msg_abc123","repeated":true}`} {
		p, _ := relayFixture(t, 202, body)
		res := p.Send(context.Background(), relayEmail(), &store.Domain{ProviderAPIKey: "k"})
		m := acceptedID.FindStringSubmatch(res.Response)
		if m == nil || m[1] != "msg_abc123" {
			t.Fatalf("no id read from %q", res.Response)
		}
	}
}

func TestBackfillRetriesAnOldSenderBlock(t *testing.T) {
	f := newSyncFixture(t, true)
	// Three weeks old: well past providerGiveUp, and still followed up.
	id := f.sentBeforeSync(t, "accepted by email.eu, id msg-old", 21*24*time.Hour)
	direct := f.sentBeforeSync(t, "250 2.0.0 OK", time.Hour)
	noID := f.sentBeforeSync(t, "accepted by email.eu", time.Hour)

	f.tick(t)
	if len(f.asked) != 0 {
		t.Fatalf("asked before the backfill: %v", f.asked)
	}
	if n, err := BackfillRelayed(f.s, time.Now()); err != nil || n != 1 {
		t.Fatalf("backfill: n=%d err=%v", n, err)
	}
	for _, other := range []int64{direct, noID} {
		if e, _ := f.s.GetEmail(other); e.ProviderStatus != "" {
			t.Fatalf("email %d was tracked: %+v", other, e)
		}
	}

	f.answer = RelayStatus{Status: "bounced", Reply: blockListReply}
	f.tick(t)
	if len(f.asked) != 1 || f.asked[0] != "eu_secret msg-old anna@outlook.test" {
		t.Fatalf("asked: %v", f.asked)
	}
	e, _ := f.s.GetEmail(id)
	if e.Status != "queued" || !e.Fallback || e.ProviderStatus != store.ProviderBounced {
		t.Fatalf("email: %+v", e)
	}
}

func TestBackfillRunsOnce(t *testing.T) {
	f := newSyncFixture(t, true)
	f.sentBeforeSync(t, "accepted by email.eu, id msg-1", time.Hour)
	if n, err := BackfillRelayed(f.s, time.Now()); err != nil || n != 1 {
		t.Fatalf("first run: n=%d err=%v", n, err)
	}
	late := f.sentBeforeSync(t, "accepted by email.eu, id msg-2", time.Hour)
	if n, err := BackfillRelayed(f.s, time.Now()); err != nil || n != 0 {
		t.Fatalf("second run: n=%d err=%v", n, err)
	}
	if e, _ := f.s.GetEmail(late); e.ProviderStatus != "" {
		t.Fatalf("second run tracked an email: %+v", e)
	}
}

func TestRelaySyncRateLimitIsNotGivingUp(t *testing.T) {
	f := newSyncFixture(t, true)
	a := f.sentBeforeSync(t, "accepted by email.eu, id msg-a", 21*24*time.Hour)
	b := f.sentBeforeSync(t, "accepted by email.eu, id msg-b", 21*24*time.Hour)
	if _, err := BackfillRelayed(f.s, time.Now()); err != nil {
		t.Fatal(err)
	}
	f.err = &RelayError{Status: http.StatusTooManyRequests}
	f.tick(t)
	if len(f.asked) != 1 {
		t.Fatalf("kept asking a rate-limited key: %v", f.asked)
	}
	for _, id := range []int64{a, b} {
		if e, _ := f.s.GetEmail(id); e.ProviderStatus != store.ProviderPending {
			t.Fatalf("email %d written off on a 429: %+v", id, e)
		}
	}
}
