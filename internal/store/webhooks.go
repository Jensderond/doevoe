package store

import (
	"strings"
)

// Webhook is one operator-configured endpoint. Secret is stored in the clear
// because it is a signing key, not a credential we verify: the dispatcher
// needs the original bytes to compute the HMAC on every delivery.
type Webhook struct {
	ID          int64
	URL, Secret string
	Events      []string
	// DomainID scopes the webhook to one sending domain; 0 means every domain
	// plus the events that belong to no domain (e.g. an egress-IP listing).
	DomainID  int64
	Enabled   bool
	CreatedAt string
}

// Subscribed reports whether w should receive event for domainID (0 when the
// event isn't about a domain). A domain-scoped webhook never sees another
// domain's events, nor domain-less ones.
func (w *Webhook) Subscribed(event string, domainID int64) bool {
	if !w.Enabled || (w.DomainID != 0 && w.DomainID != domainID) {
		return false
	}
	for _, e := range w.Events {
		if e == event {
			return true
		}
	}
	return false
}

// Webhook delivery statuses. A delivery stays pending across retries and ends
// as delivered (a 2xx answer) or failed (retries exhausted).
const (
	WebhookPending   = "pending"
	WebhookDelivered = "delivered"
	WebhookFailed    = "failed"
)

// WebhookDelivery is one queued/attempted POST. URL and Secret are joined in
// from the webhook row as it is at read time, so editing a webhook's URL
// redirects its still-pending deliveries too.
type WebhookDelivery struct {
	ID, WebhookID          int64
	Event, Payload, Status string
	Attempts               int
	NextAttemptAt          string
	ResponseCode           int
	LastError              string
	CreatedAt, DeliveredAt string
	URL, Secret            string
}

const webhookCols = `id, url, secret, events, COALESCE(domain_id,0), enabled, created_at`

func scanWebhook(row interface{ Scan(...any) error }) (*Webhook, error) {
	w := &Webhook{}
	var events string
	if err := row.Scan(&w.ID, &w.URL, &w.Secret, &events, &w.DomainID, &w.Enabled, &w.CreatedAt); err != nil {
		return nil, err
	}
	if events != "" {
		w.Events = strings.Split(events, ",")
	}
	return w, nil
}

func (s *Store) CreateWebhook(url, secret string, events []string, domainID int64) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO webhooks (url, secret, events, domain_id, created_at) VALUES (?,?,?,NULLIF(?,0),?)`,
		url, secret, strings.Join(events, ","), domainID, Now())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) GetWebhook(id int64) (*Webhook, error) {
	return scanWebhook(s.db.QueryRow(`SELECT `+webhookCols+` FROM webhooks WHERE id=?`, id))
}

func (s *Store) ListWebhooks() ([]*Webhook, error) {
	rows, err := s.db.Query(`SELECT ` + webhookCols + ` FROM webhooks ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Webhook
	for rows.Next() {
		w, err := scanWebhook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// UpdateWebhook changes where a webhook points and what it listens to. The
// secret is deliberately not editable: receivers have it configured, and a
// rotation is a delete + create.
func (s *Store) UpdateWebhook(id int64, url string, events []string, domainID int64) error {
	_, err := s.db.Exec(`UPDATE webhooks SET url=?, events=?, domain_id=NULLIF(?,0) WHERE id=?`,
		url, strings.Join(events, ","), domainID, id)
	return err
}

func (s *Store) SetWebhookEnabled(id int64, enabled bool) error {
	_, err := s.db.Exec(`UPDATE webhooks SET enabled=? WHERE id=?`, enabled, id)
	return err
}

// DeleteWebhook removes the webhook and, via ON DELETE CASCADE, its delivery
// log and anything still pending for it.
func (s *Store) DeleteWebhook(id int64) error {
	_, err := s.db.Exec(`DELETE FROM webhooks WHERE id=?`, id)
	return err
}

func (s *Store) EnqueueWebhookDelivery(webhookID int64, event, payload string) (int64, error) {
	now := Now()
	res, err := s.db.Exec(`INSERT INTO webhook_deliveries (webhook_id, event, payload, next_attempt_at, created_at)
		VALUES (?,?,?,?,?)`, webhookID, event, payload, now, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

const webhookDeliveryCols = `d.id, d.webhook_id, d.event, d.payload, d.status, d.attempts, d.next_attempt_at,
 d.response_code, d.last_error, d.created_at, d.delivered_at, w.url, w.secret`

func (s *Store) queryWebhookDeliveries(q string, args ...any) ([]*WebhookDelivery, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*WebhookDelivery
	for rows.Next() {
		d := &WebhookDelivery{}
		if err := rows.Scan(&d.ID, &d.WebhookID, &d.Event, &d.Payload, &d.Status, &d.Attempts, &d.NextAttemptAt,
			&d.ResponseCode, &d.LastError, &d.CreatedAt, &d.DeliveredAt, &d.URL, &d.Secret); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// DueWebhookDeliveries returns pending deliveries whose time has come, oldest
// first. Unlike ClaimDue for emails there is no 'sending' claim state: a
// single dispatcher loop processes each batch to completion before asking for
// the next, and a crash mid-POST just leaves the row pending — the receiver
// may then see it twice, which the documented at-least-once contract (dedupe
// on the event id) already covers. Deliveries of a disabled webhook are held
// back, not dropped: they go out when it is enabled again.
func (s *Store) DueWebhookDeliveries(limit int, now string) ([]*WebhookDelivery, error) {
	return s.queryWebhookDeliveries(`SELECT `+webhookDeliveryCols+`
		FROM webhook_deliveries d JOIN webhooks w ON w.id=d.webhook_id
		WHERE d.status='pending' AND d.next_attempt_at<=? AND w.enabled=1
		ORDER BY d.id LIMIT ?`, now, limit)
}

// ListWebhookDeliveries returns the most recent deliveries, newest first, for
// the admin page's log.
func (s *Store) ListWebhookDeliveries(limit int) ([]*WebhookDelivery, error) {
	return s.queryWebhookDeliveries(`SELECT `+webhookDeliveryCols+`
		FROM webhook_deliveries d JOIN webhooks w ON w.id=d.webhook_id
		ORDER BY d.id DESC LIMIT ?`, limit)
}

func (s *Store) MarkWebhookDelivered(id int64, code int, at string) error {
	_, err := s.db.Exec(`UPDATE webhook_deliveries SET status='delivered', attempts=attempts+1,
		response_code=?, last_error='', delivered_at=? WHERE id=?`, code, at, id)
	return err
}

func (s *Store) MarkWebhookRetry(id int64, nextAt string, code int, errMsg string) error {
	_, err := s.db.Exec(`UPDATE webhook_deliveries SET attempts=attempts+1, next_attempt_at=?,
		response_code=?, last_error=? WHERE id=?`, nextAt, code, errMsg, id)
	return err
}

func (s *Store) MarkWebhookFailed(id int64, code int, errMsg string) error {
	_, err := s.db.Exec(`UPDATE webhook_deliveries SET status='failed', attempts=attempts+1,
		response_code=?, last_error=? WHERE id=?`, code, errMsg, id)
	return err
}

// PruneWebhookDeliveries deletes deliveries created before the cutoff,
// whatever their status, so the log (and a backlog held for a webhook that
// was disabled and forgotten) can't grow without bound.
func (s *Store) PruneWebhookDeliveries(before string) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM webhook_deliveries WHERE created_at<?`, before)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
