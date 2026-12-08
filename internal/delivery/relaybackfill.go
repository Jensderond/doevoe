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
// now; the outcome, and everything that follows from one — the direct
// fallback for a sender block, the failure notification for a real bounce —
// is then RelaySync's ordinary work, at its ordinary batch rate.
//
// It is safe to run again (TrackRelayed only touches emails with no provider
// state), but the scan reads every direct-sent email on a domain that has a
// provider key, so the state flag keeps it off the path of every later start.
// A failure part-way leaves the flag unset and the next start picks up the
// rest.
func BackfillRelayed(s *store.Store, now time.Time) (int, error) {
	if done, err := s.GetState(relayBackfillDone); err != nil || done != "" {
		return 0, err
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
