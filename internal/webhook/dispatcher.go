package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"doevoe/internal/store"
)

// Schedule is the wait before each retry of a failed delivery. One initial
// attempt plus one per entry: an endpoint gets 6 tries over ~9 hours, enough
// to ride out a deploy or an evening's outage, before the delivery is marked
// failed. It is deliberately shorter than the email schedule: a webhook that
// arrives a day late is rarely still useful, and the admin page shows what
// was missed.
var Schedule = []time.Duration{
	time.Minute, 5 * time.Minute, 30 * time.Minute, 2 * time.Hour, 6 * time.Hour,
}

const (
	// requestTimeout bounds one POST end to end. Receivers are expected to
	// acknowledge quickly and do their work asynchronously; a slow one is
	// retried like a down one.
	requestTimeout = 10 * time.Second
	// retention is how long a delivery stays in the log.
	retention = 30 * 24 * time.Hour
	// maxErrLen caps what is kept of a receiver's error response.
	maxErrLen = 300
)

// Dispatcher POSTs queued deliveries.
type Dispatcher struct {
	Store *store.Store
	// Client is the HTTP client used for deliveries; nil means a default that
	// times out after requestTimeout and does not follow redirects.
	Client    *http.Client
	Interval  time.Duration
	BatchSize int

	lastPrune time.Time
}

func (d *Dispatcher) Run(ctx context.Context) {
	interval := d.Interval
	if interval == 0 {
		interval = 5 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := d.Tick(ctx, time.Now()); err != nil {
				slog.Error("webhook dispatcher tick", "err", err)
			}
		}
	}
}

func (d *Dispatcher) client() *http.Client {
	if d.Client != nil {
		return d.Client
	}
	return &http.Client{
		Timeout: requestTimeout,
		// A redirect is treated as a failed delivery rather than followed: the
		// signed payload should only ever go to the URL the admin entered.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Tick delivers one batch of due deliveries concurrently and returns when all
// of them have been recorded. Finishing the batch before the next Tick is
// what stands in for a claim state (see store.DueWebhookDeliveries).
func (d *Dispatcher) Tick(ctx context.Context, now time.Time) error {
	if now.Sub(d.lastPrune) >= time.Hour {
		d.lastPrune = now
		if _, err := d.Store.PruneWebhookDeliveries(store.FmtTime(now.Add(-retention))); err != nil {
			slog.Error("webhook prune", "err", err)
		}
	}
	batch := d.BatchSize
	if batch == 0 {
		batch = 20
	}
	due, err := d.Store.DueWebhookDeliveries(batch, store.FmtTime(now))
	if err != nil {
		return err
	}
	client := d.client()
	var wg sync.WaitGroup
	for _, del := range due {
		wg.Add(1)
		go func(del *store.WebhookDelivery) {
			defer wg.Done()
			d.deliver(ctx, client, del, now)
		}(del)
	}
	wg.Wait()
	return nil
}

// Body is the JSON document a receiver gets.
type Body struct {
	ID        string          `json:"id"`
	Type      string          `json:"type"`
	CreatedAt string          `json:"created_at"`
	Data      json.RawMessage `json:"data"`
}

func (d *Dispatcher) deliver(ctx context.Context, client *http.Client, del *store.WebhookDelivery, now time.Time) {
	body, err := json.Marshal(Body{ID: EventID(del.ID), Type: del.Event, CreatedAt: del.CreatedAt, Data: json.RawMessage(del.Payload)})
	code := 0
	if err == nil {
		code, err = post(ctx, client, del, body, now)
	}
	if err == nil {
		if err := d.Store.MarkWebhookDelivered(del.ID, code, store.Now()); err != nil {
			slog.Error("webhook: mark delivered", "delivery", del.ID, "err", err)
		}
		return
	}
	errMsg := err.Error()
	if len(errMsg) > maxErrLen {
		errMsg = errMsg[:maxErrLen]
	}
	// del.Attempts counts attempts before this one, so it indexes the wait
	// that follows this failure.
	if del.Attempts >= len(Schedule) {
		slog.Warn("webhook delivery failed permanently", "delivery", del.ID, "event", del.Event, "url", del.URL, "err", errMsg)
		if err := d.Store.MarkWebhookFailed(del.ID, code, errMsg); err != nil {
			slog.Error("webhook: mark failed", "delivery", del.ID, "err", err)
		}
		return
	}
	next := store.FmtTime(now.Add(Schedule[del.Attempts]))
	if err := d.Store.MarkWebhookRetry(del.ID, next, code, errMsg); err != nil {
		slog.Error("webhook: mark retry", "delivery", del.ID, "err", err)
	}
}

// post sends one delivery. Any 2xx is success; everything else — including a
// redirect, which is not followed — is an error carrying the status and the
// start of the response body, which is usually where a receiver says why.
func post(ctx context.Context, client *http.Client, del *store.WebhookDelivery, body []byte, now time.Time) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, del.URL, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "doevoe-webhook/1")
	req.Header.Set("X-Doevoe-Event", del.Event)
	req.Header.Set("X-Doevoe-Delivery", EventID(del.ID))
	req.Header.Set("X-Doevoe-Signature", Sign(del.Secret, now.Unix(), body))
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrLen))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp.StatusCode, nil
	}
	return resp.StatusCode, fmt.Errorf("HTTP %d: %s", resp.StatusCode, bytes.TrimSpace(snippet))
}
