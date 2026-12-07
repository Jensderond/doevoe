package admin

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"doevoe/internal/store"
	"doevoe/internal/webhook"
)

// eventOption is one checkbox in a webhook form. The templates have no
// FuncMap, so "is this event ticked for this webhook" is resolved here.
type eventOption struct {
	webhook.EventInfo
	Checked bool
}

type webhookView struct {
	*store.Webhook
	DomainName string // "" for a webhook covering every domain
	Options    []eventOption
}

type deliveryView struct {
	*store.WebhookDelivery
	// Chip is the status chip's CSS class, reusing the email status colours:
	// delivered reads as sent, pending as queued.
	Chip string
	// Retrying distinguishes "waiting for its first attempt" from "has failed
	// at least once and is waiting for the next try" among pending rows.
	Retrying bool
}

func eventOptions(selected []string, isNew bool) []eventOption {
	on := map[string]bool{}
	for _, e := range selected {
		on[e] = true
	}
	out := make([]eventOption, len(webhook.Events))
	for i, e := range webhook.Events {
		// A new webhook starts with the error events ticked: "tell me when
		// something breaks" is the common case, and email.sent — one POST per
		// delivered email — should be an explicit choice.
		out[i] = eventOption{EventInfo: e, Checked: on[e.Name] || (isNew && e.Error)}
	}
	return out
}

func (a *Admin) listWebhooks(w http.ResponseWriter, r *http.Request) {
	a.renderWebhooks(w, r, "")
}

func (a *Admin) renderWebhooks(w http.ResponseWriter, r *http.Request, newSecret string) {
	hooks, err := a.Store.ListWebhooks()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	domains, _ := a.Store.ListDomains()
	names := map[int64]string{}
	for _, d := range domains {
		names[d.ID] = d.Name
	}
	views := make([]webhookView, len(hooks))
	for i, h := range hooks {
		views[i] = webhookView{Webhook: h, DomainName: names[h.DomainID], Options: eventOptions(h.Events, false)}
	}
	recent, _ := a.Store.ListWebhookDeliveries(25)
	deliveries := make([]deliveryView, len(recent))
	for i, d := range recent {
		v := deliveryView{WebhookDelivery: d, Chip: "queued", Retrying: d.Status == store.WebhookPending && d.Attempts > 0}
		switch d.Status {
		case store.WebhookDelivered:
			v.Chip = "sent"
		case store.WebhookFailed:
			v.Chip = "failed"
		}
		deliveries[i] = v
	}
	a.render(w, r, "webhooks", map[string]any{
		"Webhooks": views, "Domains": domains, "NewOptions": eventOptions(nil, true),
		"Deliveries": deliveries, "NewSecret": newSecret,
		"MaxAttempts": len(webhook.Schedule) + 1,
	})
}

// webhookForm reads and validates the fields shared by create and update. A
// false return means the 422 has already been written.
func (a *Admin) webhookForm(w http.ResponseWriter, r *http.Request) (url string, events []string, domainID int64, ok bool) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", 400)
		return
	}
	url = strings.TrimSpace(r.FormValue("url"))
	if err := webhook.ValidateURL(url); err != nil {
		http.Error(w, err.Error(), 422)
		return
	}
	events = webhook.ValidEvents(r.Form["events"])
	if len(events) == 0 {
		http.Error(w, "select at least one event", 422)
		return
	}
	domainID, _ = strconv.ParseInt(r.FormValue("domain_id"), 10, 64)
	if domainID != 0 {
		if _, err := a.Store.GetDomain(domainID); err != nil {
			http.Error(w, "unknown domain", 422)
			return
		}
	}
	return url, events, domainID, true
}

func (a *Admin) createWebhook(w http.ResponseWriter, r *http.Request) {
	url, events, domainID, ok := a.webhookForm(w, r)
	if !ok {
		return
	}
	secret, err := webhook.NewSecret()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if _, err := a.Store.CreateWebhook(url, secret, events, domainID); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.renderWebhooks(w, r, secret) // shown exactly once, like a new API key
}

// webhookFromPath loads the webhook a /admin/webhooks/{id}/... route names,
// answering 404 itself when there is none.
func (a *Admin) webhookFromPath(w http.ResponseWriter, r *http.Request) *store.Webhook {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	h, err := a.Store.GetWebhook(id)
	if err != nil {
		http.NotFound(w, r)
		return nil
	}
	return h
}

func (a *Admin) webhookDone(w http.ResponseWriter, r *http.Request, err error) {
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	http.Redirect(w, r, "/admin/webhooks", http.StatusSeeOther)
}

func (a *Admin) updateWebhook(w http.ResponseWriter, r *http.Request) {
	h := a.webhookFromPath(w, r)
	if h == nil {
		return
	}
	url, events, domainID, ok := a.webhookForm(w, r)
	if !ok {
		return
	}
	a.webhookDone(w, r, a.Store.UpdateWebhook(h.ID, url, events, domainID))
}

func (a *Admin) setWebhookEnabled(w http.ResponseWriter, r *http.Request) {
	h := a.webhookFromPath(w, r)
	if h == nil {
		return
	}
	a.webhookDone(w, r, a.Store.SetWebhookEnabled(h.ID, r.FormValue("enabled") == "1"))
}

func (a *Admin) testWebhook(w http.ResponseWriter, r *http.Request) {
	h := a.webhookFromPath(w, r)
	if h == nil {
		return
	}
	if !h.Enabled {
		// The dispatcher holds a disabled webhook's deliveries back, so a test
		// would sit pending and look like a broken endpoint.
		http.Error(w, "enable the webhook before sending a test event", 409)
		return
	}
	if a.Webhooks == nil {
		a.webhookDone(w, r, errors.New("webhooks not configured"))
		return
	}
	a.webhookDone(w, r, a.Webhooks.SendTest(h.ID))
}

func (a *Admin) deleteWebhook(w http.ResponseWriter, r *http.Request) {
	h := a.webhookFromPath(w, r)
	if h == nil {
		return
	}
	a.webhookDone(w, r, a.Store.DeleteWebhook(h.ID))
}
