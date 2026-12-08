package delivery

import (
	"log/slog"
	"regexp"
	"time"

	"doevoe/internal/store"
)

// relayBackfillDone is the notify_state key that records the backfill ran.
const relayBackfillDone = "relay_backfill_done"

// acceptedID reads the provider's message id back out of the attempt-log
// response EmailEU.Send writes for an acceptance ("accepted by email.eu, id
// …"). Keep it in step with that string; TestAcceptedIDReadsWhatSendLogs
// fails if they drift.
var acceptedID = regexp.MustCompile(`^accepted by email\.eu, id (\S+)`)

// BackfillRelayed puts emails that email.eu accepted before the status sync
// existed under the sync, once per database.
//
// Those emails were marked plain 'sent' with no provider_message_id, so
// RelaySync never asks about them and a bounce at the provider stayed
// invisible. The id was only ever written to the attempt log, and that is
// where it is recovered from. All this does is mark them 'pending' and due
// now; finding the outcome is then RelaySync's ordinary work, at its ordinary
// batch rate.
//
// What RelaySync does not do for these is retry them: TrackRelayed marks them
// store.NoRelayRetry, so one the provider couldn't deliver is marked failed
// (and reported) and waits for the admin's Retry button. An email that
// bounced weeks ago is not resent on doevoe's own initiative.
//
// It is safe to run again (TrackRelayed only touches emails with no provider
// state), but the scan reads every direct-sent email on a domain that has a
// provider key, so the state flag keeps it off the path of every later start.
// A failure part-way leaves the flag unset and the next start picks up the
// rest.
func BackfillRelayed(s *store.Store, now time.Time) (int, error) {
	done, err := s.GetState(relayBackfillDone)
	if err != nil {
		return 0, err
	}
	if done != "" {
		// A version that did retry backfilled emails may have run the
		// backfill already, leaving some still waiting for their outcome
		// (the sync works through them in batches, and backs off when
		// rate-limited). Anything accepted before that run and still open is
		// such an email, or as old as one; take the automatic retry away
		// from those too. Idempotent, so it simply runs on every start.
		if n, err := s.StopRetriesBefore(done); err != nil {
			return 0, err
		} else if n > 0 {
			slog.Info("relay backfill: automatic retry switched off for emails accepted before the backfill", "count", n)
		}
		return 0, nil
	}
	untracked, err := s.ListUntrackedRelayed()
	if err != nil {
		return 0, err
	}
	n := 0
	checkAt := store.FmtTime(now)
	for _, u := range untracked {
		m := acceptedID.FindStringSubmatch(u.Response)
		if m == nil {
			continue // delivered directly, or accepted without an id to ask about
		}
		ok, err := s.TrackRelayed(u.ID, m[1], checkAt)
		if err != nil {
			return n, err
		}
		if ok {
			n++
		}
	}
	if n > 0 {
		slog.Info("relay backfill: emails handed to the status sync", "count", n)
	}
	return n, s.SetState(relayBackfillDone, checkAt)
}
