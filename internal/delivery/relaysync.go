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
//   - if sending it again has a chance (see retryVerdict) and the email has
//     retries left on relayRetrySchedule, it is requeued for the worker to
//     send again later, by the domain's route — the same provider, unless
//     the domain was switched in the meantime;
//   - otherwise it is marked failed and reported like any permanent failure.
//
// Each retry is a new message at the provider and comes back here as
// 'pending', so the loop is bounded by the schedule's length and by nothing
// else: relay_retries only goes back to zero on an admin retry.
type RelaySync struct {
	Store              *store.Store
	Status             StatusFunc
	Interval           time.Duration
	BatchSize          int
	OnPermanentFailure func(emailID int64)
	// OnDeferred fires after an email was requeued for a retry, like the
	// worker's hook of the same name. Optional.
	OnDeferred func(emailID int64)
}

// relayRetrySchedule is how long to wait before each automatic retry of an
// email the provider reported undelivered, counted from that report. It is
// much slower than the worker's backoff on purpose: what gets retried here is
// a receiving server refusing the provider as a sender (a block list, a
// reputation dip), and those lift over hours, not minutes. After the last
// entry the email is failed.
var relayRetrySchedule = []time.Duration{2 * time.Hour, 8 * time.Hour, 24 * time.Hour}

// RelayRetries is how many automatic retries an email gets (for the admin
// page's "retry n of m").
func RelayRetries() int { return len(relayRetrySchedule) }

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
			s.undelivered(e, st, now)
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

func (s *RelaySync) undelivered(e *store.Email, st RelayStatus, now time.Time) {
	providerStatus := st.Status
	if providerStatus == "canceled" {
		providerStatus = store.ProviderFailed
	}
	said := st.Status
	if st.Reply != "" {
		said += ": " + st.Reply
	}
	reason := "email.eu " + said

	retry, why := retryVerdict(st)
	switch {
	case !retry:
	case e.RelayRetries == store.NoRelayRetry:
		retry, why = false, "it was sent before doevoe followed up on email.eu's results; use Retry to send it again"
	case e.RelayRetries < 0 || e.RelayRetries >= len(relayRetrySchedule):
		retry, why = false, "still undelivered after "+strconv.Itoa(len(relayRetrySchedule))+" retries"
	}

	var moved bool
	var err error
	if retry {
		next := now.Add(relayRetrySchedule[e.RelayRetries])
		moved, err = s.Store.RetryRelayed(e.ID, providerStatus, reason, store.FmtTime(next))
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
	// accepted, bounced, then (on a retry) the next attempt.
	if err := s.Store.RecordAttempt(e.ID, e.Attempts, replyCode(st.Reply), "email.eu", said, 0); err != nil {
		slog.Error("relay sync: record attempt", "email", e.ID, "err", err)
	}
	if retry {
		slog.Info("relay sync: provider could not deliver, retrying later", "email", e.ID, "status", st.Status,
			"retry", e.RelayRetries+1, "in", relayRetrySchedule[e.RelayRetries])
		if s.OnDeferred != nil {
			s.OnDeferred(e.ID)
		}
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

// retryVerdict decides whether sending the same email again later has a
// chance, and says why not when it doesn't.
//
// The line it draws is between the receiving server refusing the *sender*
// and refusing the *message*. "Part of their network is on our block list"
// (a 5.7.x policy rejection) is about the provider's IP at that moment; hours
// later, or from another of its IPs, the same email may well be accepted, so
// that is retried. "No such user" or "mailbox full" would be answered the
// same way every time, so a real bounce is final — retrying it only costs the
// sending reputation another rejection.
//
// 'failed' (the provider gave up without a verdict from the recipient's
// server) is retried for the same reason: it says nothing about what the
// recipient's server would do. 'suppressed' is not: the provider refused to
// try at all and will refuse again until the address is taken off its
// suppression list, which is a manual step on the provider's side.
func retryVerdict(st RelayStatus) (retry bool, why string) {
	reply := strings.ToLower(st.Reply)
	switch st.Status {
	case "failed":
		return true, ""
	case "suppressed":
		if strings.Contains(reply, "complain") {
			return false, "the recipient reported earlier mail as spam"
		}
		return false, "the address is on email.eu's suppression list; remove it there, then use Retry"
	case "bounced":
		if policyStatus.MatchString(reply) {
			return true, ""
		}
		for _, w := range senderBlockWords {
			if strings.Contains(reply, w) {
				return true, ""
			}
		}
		return false, "the recipient's server rejected the message itself, so sending it again would get the same answer"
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
