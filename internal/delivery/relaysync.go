package delivery

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"doevoe/internal/store"
)

// StatusFunc asks a provider what became of a message it accepted
// (EmailEU.Status). An error means "not known right now", never an outcome.
type StatusFunc func(ctx context.Context, apiKey, id, rcpt string) (RelayStatus, error)

// RelaySync follows up on emails a provider accepted. A 202 from the provider
// only means it took the message; whether the recipient's server did is known
// minutes (or, for a deferred one, days) later and only on the provider's
// side. RelaySync polls for that outcome and records it, and when the
// provider could not deliver:
//
//   - if a different sender has a chance (see fallbackVerdict) and doevoe's
//     own DNS records for the domain are verified, the email is requeued with
//     Fallback set and the worker delivers it directly, once round the normal
//     schedule;
//   - otherwise it is marked failed and reported like any permanent failure.
//
// A fallback email is out of this loop for good: FallbackRelayed moves it off
// provider_status 'pending', and Route never hands a Fallback email to the
// provider. So whatever the direct attempt ends in — delivered, or a bounce
// that the worker marks failed and reports — nothing sends it a third time.
type RelaySync struct {
	Store              *store.Store
	Status             StatusFunc
	Interval           time.Duration
	BatchSize          int
	OnPermanentFailure func(emailID int64)
}

// firstProviderCheck is how long after acceptance the first status check
// happens; most mail is delivered or bounced within seconds.
const firstProviderCheck = time.Minute

// providerGiveUp is how long an outcome may stay open before the sync stops
// asking and records 'unknown'. It has to outlast the provider's own retry
// window for a deferred message, or a late bounce would go unseen.
const providerGiveUp = 7 * 24 * time.Hour

// providerCheckInterval spaces the checks out as an email ages: an outcome
// that hasn't arrived in the first minutes is a deferral, and those resolve
// on the scale of the receiving server's retry-after, not seconds. This is
// what keeps the request rate proportional to recent mail, not to everything
// still open.
func providerCheckInterval(age time.Duration) time.Duration {
	switch {
	case age < 10*time.Minute:
		return time.Minute
	case age < time.Hour:
		return 5 * time.Minute
	case age < 6*time.Hour:
		return 15 * time.Minute
	}
	return time.Hour
}

func (s *RelaySync) Run(ctx context.Context) {
	interval := s.Interval
	if interval == 0 {
		interval = 30 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.Tick(ctx, time.Now()); err != nil {
				slog.Error("relay sync tick", "err", err)
			}
		}
	}
}

func (s *RelaySync) Tick(ctx context.Context, now time.Time) error {
	batch := s.BatchSize
	if batch == 0 {
		batch = 50
	}
	due, err := s.Store.ListProviderDue(store.FmtTime(now), batch)
	if err != nil {
		return err
	}
	domains := map[int64]*store.Domain{}
	// A domain whose key was just refused or rate-limited isn't asked again
	// this tick: every further request would get the same answer.
	skip := map[int64]bool{}
	// Rate-limited is the one of those that says nothing about whether the
	// provider still has an answer, so it never counts towards giving up.
	// That matters for a burst of old emails (BackfillRelayed): past
	// providerGiveUp from the start, they would otherwise be written off as
	// 'unknown' by the first 429, without ever having been asked about.
	rateLimited := map[int64]bool{}
	for _, e := range due {
		if ctx.Err() != nil {
			return nil
		}
		d, ok := domains[e.DomainID]
		if !ok {
			if d, err = s.Store.GetDomain(e.DomainID); err != nil {
				slog.Error("relay sync: load domain", "email", e.ID, "err", err)
				d = nil
			}
			domains[e.DomainID] = d
		}
		age := now.Sub(store.ParseTime(e.SentAt))
		if e.SentAt == "" {
			age = 0
		}
		// The key is kept when a domain is switched back to direct, so mail
		// handed over before the switch is still followed to its outcome.
		if rateLimited[e.DomainID] {
			s.checkLater(e, now, age)
			continue
		}
		if d == nil || d.ProviderAPIKey == "" || skip[e.DomainID] {
			s.stillOpen(e, now, age)
			continue
		}
		st, err := s.Status(ctx, d.ProviderAPIKey, e.ProviderMessageID, e.To)
		if err != nil {
			slog.Warn("relay sync: status lookup failed", "email", e.ID, "err", err)
			var re *RelayError
			if errors.As(err, &re) && re.Status == http.StatusTooManyRequests {
				rateLimited[e.DomainID] = true
				s.checkLater(e, now, age)
				continue
			}
			if errors.As(err, &re) && (re.Status == http.StatusUnauthorized || re.Status == http.StatusForbidden) {
				skip[e.DomainID] = true
			}
			s.stillOpen(e, now, age)
			continue
		}
		switch st.Status {
		case "delivered":
			s.outcome(e, store.ProviderDelivered)
		case "complained":
			// It arrived; the recipient then reported it. Nothing to resend.
			s.outcome(e, store.ProviderComplained)
		case "bounced", "failed", "suppressed", "canceled":
			s.undelivered(e, d, st, now)
		default: // queued, deferred, scheduled, or a status newer than this code
			s.stillOpen(e, now, age)
		}
	}
	return nil
}

func (s *RelaySync) outcome(e *store.Email, providerStatus string) {
	if _, err := s.Store.SetProviderOutcome(e.ID, providerStatus); err != nil {
		slog.Error("relay sync: record outcome", "email", e.ID, "err", err)
	}
}

// stillOpen schedules the next check, or stops asking once the email is past
// providerGiveUp. Giving up changes nothing but provider_status: the email
// stays 'sent' (the provider did accept it) and no failure is reported, since
// none was observed.
func (s *RelaySync) stillOpen(e *store.Email, now time.Time, age time.Duration) {
	if age > providerGiveUp {
		slog.Warn("relay sync: no outcome from provider, giving up", "email", e.ID)
		s.outcome(e, store.ProviderUnknown)
		return
	}
	s.checkLater(e, now, age)
}

func (s *RelaySync) checkLater(e *store.Email, now time.Time, age time.Duration) {
	if err := s.Store.DeferProviderCheck(e.ID, store.FmtTime(now.Add(providerCheckInterval(age)))); err != nil {
		slog.Error("relay sync: defer check", "email", e.ID, "err", err)
	}
}

func (s *RelaySync) undelivered(e *store.Email, d *store.Domain, st RelayStatus, now time.Time) {
	providerStatus := st.Status
	if providerStatus == "canceled" {
		providerStatus = store.ProviderFailed
	}
	said := st.Status
	if st.Reply != "" {
		said += ": " + st.Reply
	}
	reason := "email.eu " + said

	retry, why := fallbackVerdict(st)
	if retry && !d.Verified() {
		retry, why = false, "doevoe's own DNS records for "+d.Name+" aren't verified, so it can't deliver directly"
	}

	var moved bool
	var err error
	if retry {
		moved, err = s.Store.FallbackRelayed(e.ID, providerStatus, reason, store.FmtTime(now))
	} else {
		moved, err = s.Store.FailRelayed(e.ID, providerStatus, reason+" — not retried: "+why)
	}
	if err != nil {
		slog.Error("relay sync: record undelivered", "email", e.ID, "err", err)
		return
	}
	if !moved {
		return // another pass already handled it
	}
	// The provider's verdict goes in the attempt log under the attempt that
	// handed the email over, so the detail page reads top to bottom:
	// accepted, bounced, then (on a fallback) the direct attempt.
	if err := s.Store.RecordAttempt(e.ID, e.Attempts, replyCode(st.Reply), "email.eu", said, 0); err != nil {
		slog.Error("relay sync: record attempt", "email", e.ID, "err", err)
	}
	if retry {
		slog.Info("relay sync: provider could not deliver, falling back to direct", "email", e.ID, "status", st.Status)
		return
	}
	slog.Info("relay sync: provider could not deliver", "email", e.ID, "status", st.Status, "why", why)
	if s.OnPermanentFailure != nil {
		s.OnPermanentFailure(e.ID)
	}
}

var (
	// A 5.7.x enhanced status is "security or policy": the receiving server
	// refusing the sender (block lists, reputation, authentication), as
	// opposed to 5.1.x/5.2.x, which are about the address or the mailbox.
	policyStatus = regexp.MustCompile(`\b5\.7\.\d{1,3}\b`)
	leadingCode  = regexp.MustCompile(`^\s*([245]\d\d)[ -]`)
)

var senderBlockWords = []string{"block list", "blocklist", "blocked", "blacklist", "reputation", "banned"}

// fallbackVerdict decides whether sending the same email from doevoe's own
// IP has a chance where the provider failed, and says why not when it
// doesn't.
//
// The line it draws is between the receiving server refusing the *sender*
// and refusing the *message*. "Part of their network is on our block list"
// (a 5.7.x policy rejection) is about the provider's IP; from another IP the
// same email may well be accepted, so that is retried. "No such user" or
// "mailbox full" would be answered identically whoever connects, so a real
// bounce is final — retrying it only costs doevoe's IP a rejection too.
//
// 'failed' (the provider gave up without a verdict from the recipient's
// server) and 'suppressed' (the provider refused to try, because of an
// earlier hard bounce — quite possibly that same block list) are retried:
// neither says anything about what the recipient's server would do. A
// suppression for a spam complaint is the exception; that recipient asked
// not to get this mail.
func fallbackVerdict(st RelayStatus) (retry bool, why string) {
	reply := strings.ToLower(st.Reply)
	switch st.Status {
	case "failed":
		return true, ""
	case "suppressed":
		if strings.Contains(reply, "complain") {
			return false, "the recipient reported earlier mail as spam"
		}
		return true, ""
	case "bounced":
		if policyStatus.MatchString(reply) {
			return true, ""
		}
		for _, w := range senderBlockWords {
			if strings.Contains(reply, w) {
				return true, ""
			}
		}
		return false, "the recipient's server rejected the message itself, so another sender would get the same answer"
	}
	return false, "email.eu did not attempt delivery"
}

// replyCode pulls the SMTP status off the front of a server reply, for the
// attempt log's code column. Zero when the reply doesn't start with one.
func replyCode(reply string) int {
	if m := leadingCode.FindStringSubmatch(reply); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}
