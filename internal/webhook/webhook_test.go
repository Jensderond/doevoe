package webhook

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"doevoe/internal/store"
)

func fixture(t *testing.T) (*store.Store, *Emitter, *store.Domain) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	d, err := s.CreateDomain("example.com", "mail1", "PEM")
	if err != nil {
		t.Fatal(err)
	}
	return s, &Emitter{Store: s}, d
}

func pending(t *testing.T, s *store.Store) []*store.WebhookDelivery {
	t.Helper()
	due, err := s.DueWebhookDeliveries(100, store.FmtTime(time.Now().Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	return due
}

func TestEmitOnlyReachesSubscribedWebhooks(t *testing.T) {
	s, m, d := fixture(t)
	other, _ := s.CreateDomain("other.example", "mail1", "PEM")
	all, _ := s.CreateWebhook("http://all.test", "s", []string{EmailFailed}, 0)
	scoped, _ := s.CreateWebhook("http://scoped.test", "s", []string{EmailFailed}, d.ID)
	s.CreateWebhook("http://otherdomain.test", "s", []string{EmailFailed}, other.ID)
	s.CreateWebhook("http://otherevent.test", "s", []string{EmailSent}, 0)
	off, _ := s.CreateWebhook("http://disabled.test", "s", []string{EmailFailed}, 0)
	s.SetWebhookEnabled(off, false)

	id, _ := s.EnqueueEmail(&store.Email{DomainID: d.ID, From: "a@example.com", To: "b@dest.test", Subject: "hi", BodyText: "secret body"})
	s.RecordAttempt(id, 1, 550, "mx.dest.test", "550 no such user", 10)
	s.MarkFailed(id, "550 no such user")
	m.EmailFailed(id)

	got := pending(t, s)
	if len(got) != 2 || got[0].WebhookID != all || got[1].WebhookID != scoped {
		t.Fatalf("deliveries = %+v, want one each for the global and the matching scoped webhook", got)
	}
	var data map[string]any
	if err := json.Unmarshal([]byte(got[0].Payload), &data); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{
		"status": "failed", "domain": "example.com", "to": "b@dest.test",
		"last_error": "550 no such user", "smtp_code": float64(550), "mx_host": "mx.dest.test",
	} {
		if data[k] != want {
			t.Errorf("data[%q] = %v, want %v", k, data[k], want)
		}
	}
	if strings.Contains(got[0].Payload, "secret body") {
		t.Error("payload must not carry the email body")
	}
}

func TestDomainlessEventSkipsScopedWebhooks(t *testing.T) {
	s, m, d := fixture(t)
	s.CreateWebhook("http://scoped.test", "s", []string{BlocklistListed}, d.ID)
	global, _ := s.CreateWebhook("http://all.test", "s", []string{BlocklistListed}, 0)

	m.Blocklist("203.0.113.7", "zen.spamhaus.org", true) // egress IP: belongs to no domain
	got := pending(t, s)
	if len(got) != 1 || got[0].WebhookID != global {
		t.Fatalf("deliveries = %+v, want only the global webhook", got)
	}
	m.Blocklist("example.com", "dbl.spamhaus.org", true) // one of our domains: scoped hears it too
	if got := pending(t, s); len(got) != 3 {
		t.Fatalf("got %d deliveries, want 3", len(got))
	}
}

func TestDomainVerificationSkipsRelayedDomains(t *testing.T) {
	s, m, d := fixture(t)
	s.CreateWebhook("http://all.test", "s", []string{DomainUnverified}, 0)
	d.Provider = store.ProviderEmailEU
	m.DomainVerification(d, false)
	if got := pending(t, s); len(got) != 0 {
		t.Fatalf("relayed domain queued %d deliveries, want 0", len(got))
	}
	d.Provider = store.ProviderDirect
	m.DomainVerification(d, false)
	if got := pending(t, s); len(got) != 1 || got[0].Event != DomainUnverified {
		t.Fatalf("deliveries = %+v", got)
	}
}

type received struct {
	header http.Header
	body   []byte
}

// receiver is a webhook endpoint that answers with the next status in codes
// (repeating the last) and records what it was sent.
func receiver(t *testing.T, codes ...int) (*httptest.Server, func() []received) {
	t.Helper()
	var mu sync.Mutex
	var got []received
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		code := codes[min(len(got), len(codes)-1)]
		got = append(got, received{r.Header.Clone(), b})
		mu.Unlock()
		w.WriteHeader(code)
		w.Write([]byte("receiver says no"))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []received { mu.Lock(); defer mu.Unlock(); return append([]received(nil), got...) }
}

func TestDispatcherSignsAndDelivers(t *testing.T) {
	s, m, _ := fixture(t)
	srv, got := receiver(t, 204)
	id, _ := s.CreateWebhook(srv.URL, "whsec_test", []string{KeyCreated}, 0)
	m.KeyCreated("prod", "example.com")

	now := time.Now()
	if err := (&Dispatcher{Store: s}).Tick(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	reqs := got()
	if len(reqs) != 1 {
		t.Fatalf("receiver got %d requests, want 1", len(reqs))
	}
	r := reqs[0]
	if want := Sign("whsec_test", now.Unix(), r.body); r.header.Get("X-Doevoe-Signature") != want {
		t.Errorf("signature = %q, want %q", r.header.Get("X-Doevoe-Signature"), want)
	}
	var body struct {
		ID, Type string
		Data     map[string]string
	}
	if err := json.Unmarshal(r.body, &body); err != nil {
		t.Fatal(err)
	}
	if body.Type != KeyCreated || body.Data["name"] != "prod" || body.ID == "" ||
		body.ID != r.header.Get("X-Doevoe-Delivery") || r.header.Get("X-Doevoe-Event") != KeyCreated {
		t.Errorf("body = %+v, headers = %v", body, r.header)
	}
	log, _ := s.ListWebhookDeliveries(10)
	if len(log) != 1 || log[0].WebhookID != id || log[0].Status != store.WebhookDelivered || log[0].ResponseCode != 204 || log[0].Attempts != 1 {
		t.Errorf("log = %+v", log[0])
	}
}

func TestDispatcherRetriesThenGivesUp(t *testing.T) {
	s, m, _ := fixture(t)
	srv, got := receiver(t, 500)
	hook, _ := s.CreateWebhook(srv.URL, "s", []string{KeyCreated}, 0)
	m.SendTest(hook)

	d := &Dispatcher{Store: s}
	now := time.Now()
	for i := 0; i <= len(Schedule); i++ {
		// Not due before its scheduled retry time...
		if err := d.Tick(context.Background(), now); err != nil {
			t.Fatal(err)
		}
		if n := len(got()); n != i+1 {
			t.Fatalf("after tick %d the receiver has %d requests, want %d", i, n, i+1)
		}
		d.Tick(context.Background(), now.Add(30*time.Second))
		if n := len(got()); n != i+1 {
			t.Fatalf("delivery retried before its backoff elapsed (attempt %d)", i+1)
		}
		log, _ := s.ListWebhookDeliveries(1)
		if i < len(Schedule) {
			if log[0].Status != store.WebhookPending || log[0].ResponseCode != 500 || !strings.Contains(log[0].LastError, "receiver says no") {
				t.Fatalf("attempt %d: delivery = %+v", i+1, log[0])
			}
			now = now.Add(Schedule[i] + time.Second) // ...and due right after it.
		} else if log[0].Status != store.WebhookFailed || log[0].Attempts != len(Schedule)+1 {
			t.Fatalf("after the last attempt: delivery = %+v", log[0])
		}
	}
}

func TestDispatcherRecoversAndHoldsDisabled(t *testing.T) {
	s, m, _ := fixture(t)
	srv, got := receiver(t, 503, 200)
	hook, _ := s.CreateWebhook(srv.URL, "s", []string{KeyCreated}, 0)
	m.SendTest(hook)
	d := &Dispatcher{Store: s}
	now := time.Now()
	d.Tick(context.Background(), now)

	// Disabled: the retry is held back, not dropped.
	s.SetWebhookEnabled(hook, false)
	later := now.Add(Schedule[0] + time.Second)
	d.Tick(context.Background(), later)
	if n := len(got()); n != 1 {
		t.Fatalf("disabled webhook received %d requests, want 1", n)
	}
	s.SetWebhookEnabled(hook, true)
	d.Tick(context.Background(), later)
	log, _ := s.ListWebhookDeliveries(1)
	if len(got()) != 2 || log[0].Status != store.WebhookDelivered || log[0].LastError != "" {
		t.Fatalf("requests = %d, delivery = %+v", len(got()), log[0])
	}
}

func TestDispatcherDoesNotFollowRedirects(t *testing.T) {
	s, m, _ := fixture(t)
	target, got := receiver(t, 200)
	redirect := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusFound))
	t.Cleanup(redirect.Close)
	hook, _ := s.CreateWebhook(redirect.URL, "s", []string{KeyCreated}, 0)
	m.SendTest(hook)
	(&Dispatcher{Store: s}).Tick(context.Background(), time.Now())
	log, _ := s.ListWebhookDeliveries(1)
	if len(got()) != 0 || log[0].Status != store.WebhookPending || log[0].ResponseCode != 302 {
		t.Fatalf("redirect target got %d requests, delivery = %+v", len(got()), log[0])
	}
}

func TestDeleteWebhookDropsItsDeliveries(t *testing.T) {
	s, m, _ := fixture(t)
	hook, _ := s.CreateWebhook("http://x.test", "s", []string{KeyCreated}, 0)
	m.SendTest(hook)
	if err := s.DeleteWebhook(hook); err != nil {
		t.Fatal(err)
	}
	if log, _ := s.ListWebhookDeliveries(10); len(log) != 0 {
		t.Fatalf("%d deliveries survived their webhook", len(log))
	}
}

func TestValidate(t *testing.T) {
	for _, u := range []string{"https://a.example/hook", "http://10.0.0.5:8080/x"} {
		if err := ValidateURL(u); err != nil {
			t.Errorf("ValidateURL(%q) = %v", u, err)
		}
	}
	for _, u := range []string{"", "a.example/hook", "ftp://a.example", "https://", "javascript:alert(1)", "https://u:p@a.example/"} {
		if err := ValidateURL(u); err == nil {
			t.Errorf("ValidateURL(%q) accepted", u)
		}
	}
	got := ValidEvents([]string{EmailSent, "bogus", EmailFailed, EmailSent})
	if strings.Join(got, ",") != EmailFailed+","+EmailSent {
		t.Errorf("ValidEvents = %v", got)
	}
}
