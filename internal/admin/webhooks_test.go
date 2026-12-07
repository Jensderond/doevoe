package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"doevoe/internal/webhook"
)

func TestWebhookLifecycle(t *testing.T) {
	s, srv, c := adminFixture(t)
	login(t, srv, c, "hunter2")
	d, _ := s.CreateDomain("example.com", "mail1", "PEM")

	// The create form pre-ticks the error events and nothing else.
	resp, _ := c.Get(srv.URL + "/admin/webhooks")
	page := readBody(t, resp)
	if !strings.Contains(page, `value="email.failed" checked`) || strings.Contains(page, `value="email.sent" checked`) {
		t.Error("new-webhook form should default to the error events only")
	}

	resp, _ = c.PostForm(srv.URL+"/admin/webhooks", url.Values{
		"url": {"https://app.example/hook"}, "events": {webhook.EmailFailed, "bogus"}, "domain_id": {"0"}})
	page = readBody(t, resp)
	hooks, _ := s.ListWebhooks()
	if len(hooks) != 1 || strings.Join(hooks[0].Events, ",") != webhook.EmailFailed || !hooks[0].Enabled {
		t.Fatalf("webhooks = %+v", hooks)
	}
	h := hooks[0]
	if !strings.HasPrefix(h.Secret, "whsec_") || !strings.Contains(page, h.Secret) {
		t.Error("the signing secret should be shown on the create response")
	}
	resp, _ = c.Get(srv.URL + "/admin/webhooks")
	if strings.Contains(readBody(t, resp), h.Secret) {
		t.Error("the signing secret must not be shown again")
	}

	base := srv.URL + "/admin/webhooks/1"
	post := func(path string, v url.Values) int {
		t.Helper()
		resp, err := c.PostForm(base+path, v)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := post("", url.Values{"url": {"https://new.example/hook"},
		"events": {webhook.EmailSent, webhook.EmailDeferred}, "domain_id": {"1"}}); code != http.StatusSeeOther {
		t.Fatalf("update = %d", code)
	}
	h, _ = s.GetWebhook(1)
	if h.URL != "https://new.example/hook" || h.DomainID != d.ID || len(h.Events) != 2 {
		t.Fatalf("after update: %+v", h)
	}

	post("/enabled", url.Values{"enabled": {"0"}})
	if h, _ = s.GetWebhook(1); h.Enabled {
		t.Fatal("webhook still enabled")
	}
	if code := post("/test", nil); code != http.StatusConflict {
		t.Errorf("test on a disabled webhook = %d, want 409", code)
	}
	post("/enabled", url.Values{"enabled": {"1"}})
	if code := post("/test", nil); code != http.StatusSeeOther {
		t.Errorf("test = %d", code)
	}
	if log, _ := s.ListWebhookDeliveries(10); len(log) != 1 || log[0].Event != webhook.Test {
		t.Fatalf("deliveries = %+v", log)
	}
	resp, _ = c.Get(srv.URL + "/admin/webhooks")
	if page = readBody(t, resp); !strings.Contains(page, "webhook.test") || !strings.Contains(page, "example.com") {
		t.Error("page should list the test delivery and the scoped domain")
	}

	post("/delete", nil)
	if hooks, _ := s.ListWebhooks(); len(hooks) != 0 {
		t.Fatal("webhook not deleted")
	}
	if code := post("/delete", nil); code != http.StatusNotFound {
		t.Errorf("delete of a missing webhook = %d, want 404", code)
	}
}

func TestWebhookFormValidation(t *testing.T) {
	s, srv, c := adminFixture(t)
	login(t, srv, c, "hunter2")
	for name, v := range map[string]url.Values{
		"bad url":        {"url": {"app.example/hook"}, "events": {webhook.EmailFailed}},
		"no events":      {"url": {"https://app.example/hook"}},
		"unknown events": {"url": {"https://app.example/hook"}, "events": {"bogus"}},
		"unknown domain": {"url": {"https://app.example/hook"}, "events": {webhook.EmailFailed}, "domain_id": {"99"}},
	} {
		resp, _ := c.PostForm(srv.URL+"/admin/webhooks", v)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("%s: status = %d, want 422", name, resp.StatusCode)
		}
	}
	if hooks, _ := s.ListWebhooks(); len(hooks) != 0 {
		t.Errorf("invalid forms created %d webhooks", len(hooks))
	}
}
