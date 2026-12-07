package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"doevoe/internal/send"
	"doevoe/internal/store"
)

// maxRequestBodyBytes caps the size of a POST /api/v1/emails body. Without
// this, an unauthenticated-in-effect (or malicious authenticated) caller
// could send an arbitrarily large body and exhaust memory/disk decoding and
// storing it.
//
// It is derived from the attachment limits rather than chosen: attachments
// arrive base64-encoded in the JSON, so send.MaxTotalAttachmentBytes (15MB of
// file data) is ~20.5MB on the wire, and JSON string escaping, the bodies and
// the headers sit on top of that. 32MB leaves room for all of it while still
// bounding the worst case; the attachment caps in internal/send, not this
// number, are what a caller actually hits, and they are the limit the README
// documents. Raise them together or a caller gets a body-too-large error
// where an attachment-too-large error was meant.
const maxRequestBodyBytes = 32 << 20 // 32MB

type Server struct{ Store *store.Store }

func (s *Server) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/emails", s.postEmail)
	mux.HandleFunc("GET /api/v1/emails/{id}", s.getEmail)
}

func (s *Server) auth(w http.ResponseWriter, r *http.Request) *store.APIKey {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if token == "" || token == r.Header.Get("Authorization") {
		jsonError(w, 401, "missing bearer token")
		return nil
	}
	k, err := s.Store.GetAPIKeyByHash(store.HashAPIKey(token))
	if err != nil || k == nil {
		jsonError(w, 401, "invalid api key")
		return nil
	}
	s.Store.TouchAPIKey(k.ID, store.Now())
	return k
}

// sendRequest mirrors the public API's JSON request body. Explicit tags are
// required on every field: without them, encoding/json's case-insensitive
// fallback matches "ReplyTo" against keys like "replyto" or "REPLYTO", but
// NOT against the spec's snake_case "reply_to" (the fallback ignores case,
// not underscores), so a caller-supplied reply_to would silently decode to
// "" instead of erroring or populating the field. Every other field happens
// to work by accident today because none of the others contain an
// underscore in the wire format.
type sendRequest struct {
	From        string            `json:"from"`
	To          string            `json:"to"`
	Subject     string            `json:"subject"`
	HTML        string            `json:"html"`
	Text        string            `json:"text"`
	ReplyTo     string            `json:"reply_to"`
	Headers     map[string]string `json:"headers"`
	Attachments []attachmentReq   `json:"attachments"`
}

// attachmentReq is one entry of the request's "attachments" array. Content is
// base64 — JSON has no byte type, and the alternative (a multipart/form-data
// upload endpoint) would mean a second request shape for what is otherwise a
// single atomic send. The same explicit-tag rule as sendRequest applies:
// "content_type" and "content_id" would not decode without them.
type attachmentReq struct {
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	Content     string `json:"content"`
	Disposition string `json:"disposition"`
	ContentID   string `json:"content_id"`
}

func (s *Server) postEmail(w http.ResponseWriter, r *http.Request) {
	k := s.auth(w, r)
	if k == nil {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	var req sendRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			jsonError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		jsonError(w, 400, "invalid json: "+err.Error())
		return
	}
	res, serr := send.Send(s.Store, k.ID, k.DomainID, send.Input{
		From: req.From, To: req.To, Subject: req.Subject, HTML: req.HTML, Text: req.Text,
		ReplyTo: req.ReplyTo, Headers: req.Headers, Attachments: req.attachments(),
		IdempotencyKey: r.Header.Get("Idempotency-Key"),
	})
	if serr != nil {
		jsonError(w, serr.Code, serr.Msg)
		return
	}
	code := 202
	if res.Replay {
		code = 200
	}
	writeJSON(w, code, map[string]any{"id": res.ID, "status": res.Status})
}

// attachments maps the request's attachment array onto send.Attachment. The
// wire types are kept separate from send's so the JSON field names live in
// exactly one place (these tags) and adding a field to either side is not
// silently a public API change on the other.
func (r sendRequest) attachments() []send.Attachment {
	if len(r.Attachments) == 0 {
		return nil
	}
	out := make([]send.Attachment, len(r.Attachments))
	for i, a := range r.Attachments {
		out[i] = send.Attachment{
			Filename: a.Filename, ContentType: a.ContentType, ContentBase64: a.Content,
			Disposition: a.Disposition, ContentID: a.ContentID,
		}
	}
	return out
}

func (s *Server) getEmail(w http.ResponseWriter, r *http.Request) {
	k := s.auth(w, r)
	if k == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		jsonError(w, 400, "bad id")
		return
	}
	e, err := s.Store.GetEmail(id)
	if err != nil || e.DomainID != k.DomainID {
		jsonError(w, 404, "not found")
		return
	}
	out := map[string]any{
		"id": e.ID, "status": e.Status, "attempts": e.Attempts,
		"last_error": e.LastError, "created_at": e.CreatedAt, "sent_at": e.SentAt,
	}
	// Only for an email that went to a provider: there "sent" means the
	// provider accepted it, and this is what the provider reported since.
	if e.ProviderStatus != "" {
		out["provider_status"] = e.ProviderStatus
		out["fallback"] = e.Fallback
	}
	writeJSON(w, 200, out)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func jsonError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
