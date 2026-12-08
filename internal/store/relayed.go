package store

// What a provider last reported for an email handed to its API. Pending is
// the only state the status sync (delivery/relaysync.go) still asks about;
// every other value is final.
const (
	ProviderPending    = "pending"
	ProviderDelivered  = "delivered"
	ProviderBounced    = "bounced"
	ProviderFailed     = "failed"
	ProviderSuppressed = "suppressed"
	ProviderComplained = "complained"
	// ProviderUnknown: the provider never reported an outcome within the
	// sync's window, so doevoe stopped asking. The email stays 'sent'.
	ProviderUnknown = "unknown"
)

// relayedGuard is the WHERE tail every status-sync write carries. The sync
// reads an email, asks the provider over HTTP, then writes — and in between an
// admin can't have touched it (a 'sent' email is neither retryable nor
// cancelable), but a second sync pass could have. Guarding on the state that
// was read makes each transition happen at most once, which is what keeps a
// bounce from queueing two fallback sends or two notifications.
const relayedGuard = ` WHERE id=? AND status='sent' AND provider_status='pending'`

// MarkRelayed is MarkSent for an email a provider accepted: it also records
// the provider's id for the message and schedules the first status check.
// 'sent' means here what it always meant on this path — accepted by the
// provider — and provider_status carries what happened after.
func (s *Store) MarkRelayed(id int64, at, providerID, checkAt string) error {
	_, err := s.db.Exec(`UPDATE emails SET status='sent', attempts=attempts+1, sent_at=?, last_error='',
		provider_message_id=?, provider_status='pending', provider_check_at=? WHERE id=?`, at, providerID, checkAt, id)
	return err
}

// ListProviderDue returns relayed emails whose outcome is still open and
// whose next check is due, longest-waiting first.
func (s *Store) ListProviderDue(now string, limit int) ([]*Email, error) {
	rows, err := s.db.Query(`SELECT `+emailCols+` FROM emails
		WHERE provider_status='pending' AND status='sent' AND provider_check_at<=?
		ORDER BY provider_check_at LIMIT ?`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Email
	for rows.Next() {
		e, err := scanEmail(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeferProviderCheck leaves the outcome open and moves the next check.
func (s *Store) DeferProviderCheck(id int64, checkAt string) error {
	_, err := s.db.Exec(`UPDATE emails SET provider_check_at=?`+relayedGuard, checkAt, id)
	return err
}

// SetProviderOutcome closes the outcome without changing the email's own
// status: for a delivery, or for giving up asking. Reports whether this call
// made the transition.
func (s *Store) SetProviderOutcome(id int64, providerStatus string) (bool, error) {
	return changed(s.db.Exec(`UPDATE emails SET provider_status=?`+relayedGuard, providerStatus, id))
}

// FailRelayed turns an email the provider accepted but could not deliver into
// a permanent failure. sent_at is cleared: it was never delivered. attempts is
// left alone — the provider's verdict belongs to the attempt that handed the
// email over, it isn't another one.
func (s *Store) FailRelayed(id int64, providerStatus, errMsg string) (bool, error) {
	return changed(s.db.Exec(`UPDATE emails SET status='failed', provider_status=?, last_error=?, sent_at=''`+relayedGuard,
		providerStatus, errMsg, id))
}

// FallbackRelayed puts an email the provider could not deliver back on the
// queue with fallback set, so the worker's next claim delivers it directly.
// provider_status keeps the provider's verdict, which also takes the email
// out of the sync's reach for good: whatever the direct attempt ends in, it
// is never handed to the provider or asked about again.
func (s *Store) FallbackRelayed(id int64, providerStatus, errMsg, now string) (bool, error) {
	return changed(s.db.Exec(`UPDATE emails SET status='queued', fallback=1, provider_status=?, last_error=?, sent_at='',
		next_attempt_at=?`+relayedGuard, providerStatus, errMsg, now, id))
}

func changed(res interface{ RowsAffected() (int64, error) }, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// UntrackedRelayed is a 'sent' email the status sync has never been told
// about, with what its last delivery attempt logged.
type UntrackedRelayed struct {
	ID       int64
	Response string
}

// ListUntrackedRelayed returns the 'sent' emails that carry no provider
// state, on domains that have a provider key, each with the response of its
// last delivery attempt. It exists for delivery.BackfillRelayed: emails a
// provider accepted before the status sync existed were marked with plain
// MarkSent, so the only record of the provider's message id is that attempt's
// response text. The caller decides from the response which of them were
// relayed at all — an email on the same domain that went direct is in this
// list too.
func (s *Store) ListUntrackedRelayed() ([]UntrackedRelayed, error) {
	rows, err := s.db.Query(`SELECT e.id, a.response FROM emails e
		JOIN domains d ON d.id=e.domain_id AND d.provider_api_key<>''
		JOIN delivery_attempts a ON a.id=(SELECT MAX(id) FROM delivery_attempts WHERE email_id=e.id)
		WHERE e.status='sent' AND e.provider_status='' AND e.fallback=0
		ORDER BY e.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UntrackedRelayed
	for rows.Next() {
		var u UntrackedRelayed
		if err := rows.Scan(&u.ID, &u.Response); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// TrackRelayed hands an already-'sent' email to the status sync: what
// MarkRelayed would have recorded had the sync existed when the provider
// accepted it. Guarded on the email having no provider state, so it can never
// reopen an outcome the sync already closed.
func (s *Store) TrackRelayed(id int64, providerID, checkAt string) (bool, error) {
	return changed(s.db.Exec(`UPDATE emails SET provider_message_id=?, provider_status='pending', provider_check_at=?
		WHERE id=? AND status='sent' AND provider_status=''`, providerID, checkAt, id))
}
