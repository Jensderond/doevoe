// Package webhook delivers doevoe's events to operator-configured HTTP
// endpoints. It has two halves that only meet in the store:
//
//   - Emitter turns something that just happened (an email reached a final or
//     retry state, a domain lost verification, a blacklist listing changed)
//     into one webhook_deliveries row per subscribed webhook. It runs inline
//     on the caller's goroutine — the delivery worker, the hourly loops, an
//     admin request — so it does no network I/O and never returns an error:
//     like notifications, webhooks are fail-open and must not be able to hold
//     up or fail the operation they report on.
//   - Dispatcher drains that table: signs each payload, POSTs it, and retries
//     on its own schedule. Because the outbox is in SQLite, a receiver outage
//     or a doevoe restart delays an event instead of dropping it.
package webhook

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"

	"doevoe/internal/store"
)

const (
	EmailSent        = "email.sent"
	EmailDeferred    = "email.deferred"
	EmailFailed      = "email.failed"
	DomainVerified   = "domain.verified"
	DomainUnverified = "domain.unverified"
	BlocklistListed  = "blocklist.listed"
	BlocklistCleared = "blocklist.delisted"
	KeyCreated       = "api_key.created"
	KeyRevoked       = "api_key.revoked"

	// Test is sent by the admin page's "Send test event" button. It is not in
	// Events: nobody subscribes to it, it goes to the one webhook it was
	// requested for.
	Test = "webhook.test"
)

// EventInfo describes one subscribable event for the admin UI.
type EventInfo struct {
	Name, Description string
	// Error marks the events that mean something went wrong; the admin form
	// pre-selects these for a new webhook, since "tell me when it breaks" is
	// what most webhooks are for.
	Error bool
}

// Events is the catalog of subscribable events, in display order. It is the
// single list the admin form renders and ValidEvents checks against.
var Events = []EventInfo{
	{EmailFailed, "An email failed permanently: rejected by the recipient's server, or retries ran out.", true},
	{EmailDeferred, "A delivery attempt failed temporarily and the email was scheduled for a retry.", true},
	{EmailSent, "An email was accepted by the recipient's mail server (or by the relay provider).", false},
	{DomainUnverified, "A domain's SPF/DKIM/DMARC records stopped verifying, so its sends are now refused.", true},
	{DomainVerified, "A domain's DNS records verified and it can send.", false},
	{BlocklistListed, "The sending IP or a domain was newly listed on a DNS blacklist.", true},
	{BlocklistCleared, "A blacklist listing was removed.", false},
	{KeyCreated, "An API key was created.", false},
	{KeyRevoked, "An API key was revoked.", false},
}

var ErrInvalidURL = errors.New("webhook URL must be an absolute http:// or https:// URL")

// ValidateURL accepts any absolute http(s) URL. Private and loopback hosts
// are deliberately allowed: the only one who can set a webhook is the admin,
// and "POST to the app container next to me" is a normal self-hosted setup.
func ValidateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return ErrInvalidURL
	}
	return nil
}

// ValidEvents filters names down to known events, in catalog order and
// without duplicates, so what's stored never depends on form field order.
func ValidEvents(names []string) []string {
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	var out []string
	for _, e := range Events {
		if want[e.Name] {
			out = append(out, e.Name)
		}
	}
	return out
}

// NewSecret returns a fresh signing secret for a webhook.
func NewSecret() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "whsec_" + hex.EncodeToString(buf), nil
}

// Sign computes the X-Doevoe-Signature header value for body sent at unix
// time ts: "t=<ts>,v1=<hex hmac-sha256 of '<ts>.<body>'>". The timestamp is
// inside the MAC so a receiver can reject a replayed old delivery by age.
func Sign(secret string, ts int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	t := strconv.FormatInt(ts, 10)
	mac.Write([]byte(t))
	mac.Write([]byte("."))
	mac.Write(body)
	return "t=" + t + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

// Emitter queues events for delivery. See the package comment for why none
// of its methods return an error.
type Emitter struct {
	Store *store.Store
}

// Emit queues event for every enabled webhook subscribed to it. domainID is
// the sending domain the event is about, or 0 for none. data is marshalled
// once and becomes the "data" member of each delivery's JSON body.
func (m *Emitter) Emit(event string, domainID int64, data any) {
	hooks, err := m.Store.ListWebhooks()
	if err != nil {
		slog.Error("webhook: list", "event", event, "err", err)
		return
	}
	m.emitTo(hooks, event, domainID, data)
}

func (m *Emitter) emitTo(hooks []*store.Webhook, event string, domainID int64, data any) {
	var payload []byte
	for _, h := range hooks {
		if !h.Subscribed(event, domainID) {
			continue
		}
		if payload == nil {
			var err error
			if payload, err = json.Marshal(data); err != nil {
				slog.Error("webhook: marshal", "event", event, "err", err)
				return
			}
		}
		if _, err := m.Store.EnqueueWebhookDelivery(h.ID, event, string(payload)); err != nil {
			slog.Error("webhook: enqueue", "event", event, "webhook", h.ID, "err", err)
		}
	}
}

// SendTest queues a webhook.test event for one webhook regardless of what it
// subscribes to, so an endpoint can be checked without waiting for real mail
// to fail.
func (m *Emitter) SendTest(webhookID int64) error {
	payload, _ := json.Marshal(map[string]string{"message": "This is a test event from doevoe."})
	_, err := m.Store.EnqueueWebhookDelivery(webhookID, Test, string(payload))
	return err
}

// emailData is the "data" of every email.* event. It is the status API's
// view of an email plus who/what it was, and — deliberately — never the body
// or attachments: a webhook endpoint is one more place mail content would
// otherwise leak to.
type emailData struct {
	ID            int64  `json:"id"`
	Status        string `json:"status"`
	Domain        string `json:"domain"`
	From          string `json:"from"`
	To            string `json:"to"`
	Subject       string `json:"subject"`
	Attempts      int    `json:"attempts"`
	LastError     string `json:"last_error"`
	SMTPCode      int    `json:"smtp_code"`
	MXHost        string `json:"mx_host"`
	NextAttemptAt string `json:"next_attempt_at,omitempty"`
	CreatedAt     string `json:"created_at"`
	SentAt        string `json:"sent_at,omitempty"`
	// System marks doevoe's own notification emails, so a receiver that only
	// cares about its application's mail can skip them.
	System bool `json:"system"`
}

// email queues an email.* event. It is called by the delivery worker right
// after the status write, once per email per attempt, so the common case —
// no webhook wants this event — must stay one cheap query: the subscription
// check comes before the email and its attempt log are read.
func (m *Emitter) email(event string, emailID int64) {
	hooks, err := m.Store.ListWebhooks()
	if err != nil {
		slog.Error("webhook: list", "event", event, "err", err)
		return
	}
	wanted := false
	for _, h := range hooks {
		for _, ev := range h.Events {
			wanted = wanted || (h.Enabled && ev == event)
		}
	}
	if !wanted {
		return
	}
	e, err := m.Store.GetEmail(emailID)
	if err != nil {
		slog.Error("webhook: load email", "event", event, "email", emailID, "err", err)
		return
	}
	data := emailData{
		ID: e.ID, Status: e.Status, From: e.From, To: e.To, Subject: e.Subject,
		Attempts: e.Attempts, LastError: e.LastError, CreatedAt: e.CreatedAt, SentAt: e.SentAt,
		System: e.IsSystem,
	}
	if event == EmailDeferred {
		data.NextAttemptAt = e.NextAttemptAt
	}
	if d, err := m.Store.GetDomain(e.DomainID); err == nil {
		data.Domain = d.Name
	}
	if attempts, err := m.Store.ListAttempts(e.ID); err == nil && len(attempts) > 0 {
		last := attempts[len(attempts)-1]
		data.SMTPCode, data.MXHost = last.SMTPCode, last.MXHost
	}
	m.emitTo(hooks, event, e.DomainID, data)
}

// EmailSent, EmailDeferred and EmailFailed are wired to the delivery worker's
// OnSent / OnDeferred / OnPermanentFailure hooks.
func (m *Emitter) EmailSent(emailID int64)     { m.email(EmailSent, emailID) }
func (m *Emitter) EmailDeferred(emailID int64) { m.email(EmailDeferred, emailID) }
func (m *Emitter) EmailFailed(emailID int64)   { m.email(EmailFailed, emailID) }

// DomainVerification is called (via domains.VerifyNotify) only when a
// persisted DNS check flipped the domain between verified and not — never for
// an indeterminate check, and never on a check that confirmed the status quo.
//
// A relayed domain is skipped: it sends on its provider key, not on these
// records (Domain.CanSend), so "unverified" would announce an outage that
// isn't one.
func (m *Emitter) DomainVerification(d *store.Domain, verified bool) {
	if d.Relayed() {
		return
	}
	event := DomainUnverified
	if verified {
		event = DomainVerified
	}
	m.Emit(event, d.ID, map[string]any{
		"domain": d.Name, "verified": verified,
		"spf": d.SPFVerified, "dkim": d.DKIMVerified, "dmarc": d.DMARCVerified,
	})
}

// Blocklist is called on a listing transition. target is the egress IP or a
// domain name; when it is one of our domains the event is attributed to it,
// so that domain's scoped webhooks hear about it too.
func (m *Emitter) Blocklist(target, zone string, listed bool) {
	event := BlocklistCleared
	if listed {
		event = BlocklistListed
	}
	m.Emit(event, m.domainID(target), map[string]any{"target": target, "zone": zone, "listed": listed})
}

func (m *Emitter) KeyCreated(name, domainName string) { m.key(KeyCreated, name, domainName) }
func (m *Emitter) KeyRevoked(name, domainName string) { m.key(KeyRevoked, name, domainName) }

func (m *Emitter) key(event, name, domainName string) {
	m.Emit(event, m.domainID(domainName), map[string]any{"name": name, "domain": domainName})
}

func (m *Emitter) domainID(name string) int64 {
	if d, err := m.Store.GetDomainByName(name); err == nil && d != nil {
		return d.ID
	}
	return 0
}

// EventID is the "id" a delivery carries in its body and X-Doevoe-Delivery
// header. It is stable across retries of the same delivery, which is what
// lets a receiver dedupe.
func EventID(deliveryID int64) string { return fmt.Sprintf("evt_%d", deliveryID) }
