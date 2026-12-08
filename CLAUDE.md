# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

doevoe is a self-hosted transactional email API: a single Go binary that queues, DKIM-signs,
and delivers mail directly to recipient MX servers (or, per domain, hands it to email.eu's
sending API as the last hop), with a
JSON send/status API and a server-rendered admin UI for domain/DKIM setup, API keys, and
delivery logs. Embedded SQLite is the only datastore.

## Commands

```bash
go build ./...                 # build everything
go run ./cmd/doevoe             # run the server (requires DOEVOE_* env vars, see .env.example)
go vet ./...                    # matches CI
go test ./...                   # matches CI
go test ./internal/delivery/... -run TestName -v   # single test in a package
go run ./cmd/seed-demo /tmp/somedir   # populate a scratch DB with demo data for screenshots (dev-only, not shipped)
```

CI (`.github/workflows/docker.yml`) runs `go vet ./...` and `go test ./...` on every push to
`main`, then builds and pushes the Docker image to `ghcr.io/<repo>` (tagged `latest` on main,
plus semver/sha tags).

There is no linter config beyond `go vet`; there's no Makefile.

## Architecture

Wiring lives entirely in `cmd/doevoe/main.go` — read it first to see how the pieces below are
connected. There's one `*store.Store` (SQLite) shared by everything; all cross-package
coordination goes through it plus a few injected function fields (dependency injection via
struct fields, not interfaces/DI framework):

- **`internal/store`** — the SQLite schema (embedded as a Go string constant) and all queries.
  `db.SetMaxOpenConns(1)` is deliberate: SQLite is single-writer, so this sidesteps
  `SQLITE_BUSY` entirely rather than adding retry logic. Timestamps are stored as RFC3339
  strings (`store.Now()` / `store.FmtTime()` / `store.ParseTime()`), not SQLite's native time
  type. `notify_pending_failures` / `notify_state` are how `internal/notify` persists
  cross-tick state without its own storage. Attachment bytes live in the
  `email_attachments` side table, never in the `emails` row: every list query and
  `ClaimDue` select `emailCols`, so a BLOB there would be dragged through the
  admin email list and every worker tick. `emails.attachment_count` is the
  denormalized counter that lets a caller detect attachments without touching the
  BLOBs, and `EnqueueEmail` writes the email row and its attachment rows in one
  transaction so `ClaimDue` can never claim a half-attached email.
- **`internal/api`** — the public JSON API (`POST /api/v1/emails`, `GET /api/v1/emails/{id}`),
  bearer-token auth against `store.APIKey`. Validates everything it can up front (addresses,
  header values, from-domain match, domain verification) so a bad request never becomes a
  queued email that can never send. Idempotency-Key handling is check-then-insert with a
  fallback re-check on unique-constraint failure (`enqueueOrReplay`) since the two aren't
  atomic.
- **`internal/admin`** — server-rendered HTML admin UI (`html/template`, embedded
  `templates/*.html` + `static/*`), single-admin-password auth with a random session token
  cookie (`SameSite=Lax`, no CSRF token — see v1 scope notes in README). Owns domain
  create/verify, API key create/revoke, and the email list/detail/retry/cancel views.
  The retry/cancel status rules live in one place per layer: `retryable`/`cancelable`
  in `admin.go` decide what the page offers, and the store's conditional UPDATEs
  (`RequeueEmail`/`CancelEmail`, guarded on status) are the authority that keeps
  either action from racing a worker mid-send.
  The email list is date-bounded by default (`defaultEmailRange`): `resolveEmailWindow`
  turns the `range`/`from`/`to` query params into one `emailWindow` that feeds both the
  store filter and every link on the page, so a rendered link can never re-resolve to a
  different period than the page it came from. Dates beat `range` there — that's what
  makes typing a date in the filter form switch to a custom window, while the period
  chips (links outside the `<details>`, carrying no dates) clear it. No JS involved.
- **`internal/delivery`** — the sending pipeline:
  - `worker.go`: polls `store.ClaimDue` on a ticker, delivers concurrently with a
    per-recipient-domain concurrency limit (semaphore per domain), recovers panics per-email
    so one bad email can't kill a tick, and reschedules on `backoff.go`'s fixed schedule
    (`1m → 5m → 15m → 1h → 4h → 12h → 24h`) or marks permanently failed once exhausted.
  - `sender.go`: does the actual SMTP — MX lookup (capped to `maxMXAttempts`), opportunistic
    STARTTLS with a forced post-handshake `Hello()` to surface bad certs immediately, and a
    hard per-Send socket-level deadline (`OverallTimeout`, wraps the *entire* dial+handshake+
    I/O, not just go-smtp's internal timers) that must stay well under the worker's
    stale-`sending` requeue window — these two constants are load-bearing together; read the
    comments on `staleSendingWindow` (worker.go) and `defaultOverallTimeout`/`commandTimeout`/
    `submissionTimeout` (sender.go) before changing either.
  - `classify.go`: SMTP 5xx (and "recipient domain doesn't exist" DNS errors) are permanent;
    everything else is temporary and retried.
  - `relay.go`: the alternative last hop. A domain's `provider` column (`store.ProviderDirect`
    / `store.ProviderEmailEU`, set on the admin domain page) picks, via `delivery.Route` in
    `main.go`, between `Sender.Send` and `EmailEU.Send`, which POSTs the email's fields to
    email.eu's API (no MIME build, no DKIM — the provider does both). Read the comments on
    `RelayError.Permanent` (401/403 are deliberately temporary: a key problem must not fail
    queued mail), the `Idempotency-Key` (what makes a retry after a lost response safe), and
    `relayTimeout` (same stale-`sending` constraint as the direct sender) before changing them.
  - `relaysync.go`: `RelaySync` polls email.eu (`EmailEU.Status`) for the outcome of every
    email it accepted — a 202 is not a delivery. State lives on the email row
    (`provider_message_id`, `provider_status`, `provider_check_at`; transitions in
    `store/relayed.go`, all guarded on `status='sent' AND provider_status='pending'` so each
    happens once). When the provider couldn't deliver, `retryVerdict` decides between
    requeueing for another send through the domain's route (`store.RetryRelayed`, on
    `relayRetrySchedule`: 2h → 8h → 24h after each report, counted in `relay_retries`) and
    marking failed + notifying. A lookup error is never an outcome. Every retry — the
    sync's or an admin's — bumps `relay_seq`, which is in the provider's Idempotency-Key;
    without that the provider would replay the bounced message's acceptance and send
    nothing. An admin retry also resets `relay_retries`, which is the only thing that
    does, so the loop is bounded by the schedule's length. The `fallback` column is
    history: an earlier version delivered such emails directly; nothing writes it now.
  - `relaybackfill.go`: `BackfillRelayed` runs once per database at startup (flag in
    `notify_state`) and hands emails the provider accepted before the sync existed to it,
    recovering the provider's message id from the attempt-log response `EmailEU.Send` wrote —
    so that response text is parsed, not just displayed. Backfilled emails are marked
    `store.NoRelayRetry`: the sync learns their outcome but never resends them — that is
    the admin's Retry button.
  - `message.go` / `attachments.go`: builds and DKIM-signs the RFC 5322 message.
    The body is assembled as a MIME tree (`buildBody`) because attachments make
    the structure conditional: `text/*` alone, or `multipart/alternative`, wrapped
    in `multipart/related` when there are inline (cid:) parts, wrapped in
    `multipart/mixed` when there are file attachments — that nesting order is what
    makes both inline images and downloadable files render in mainstream clients.
    An email with no attachments produces exactly the bytes it did before
    attachments existed. `BuildMessage` refuses to build when
    `AttachmentCount > 0` and no attachments are loaded, so a caller that skipped
    `ListAttachments` gets a retryable error rather than a delivered email
    silently missing its invoice.
- **`internal/dkimkeys`** — DKIM keypair generation and DNS record text generation
  (`dkimkeys.Records`) shown in the admin UI.
- **`internal/dnscheck`** — looks up SPF/DKIM/DMARC TXT records and compares against expected
  values. Distinguishes a genuine "record missing" answer from a transient resolver failure
  (`Result.Indeterminate`) — callers (admin verify handler, hourly recheck loop in
  `main.go`) must never persist an indeterminate result, since that would flip an
  already-verified domain to unverified and fail-close its sends with 403 on a mere DNS blip.
- **`internal/notify`** — a one-minute-ticker loop (`Notifier.Run`) with three independent
  ticks: failure digest (batched, hourly cooldown), per-domain elevated-failure-rate alerts
  (arm/re-arm via `notify_state`), and monthly stats. All notifications are sent by enqueueing
  a normal `store.Email` through the same delivery pipeline (`Notifier.enqueue`), which
  fail-safe skips (no error) if the system domain isn't verified, and never queues about the
  permanent failure of a notification itself (`IsSystem` loop guard in `PermanentFailure`).
- **`internal/webhook`** — outgoing webhooks, in two halves that only meet in the store.
  `Emitter` is called inline from the worker hooks (`OnSent`/`OnDeferred`/`OnPermanentFailure`),
  `domains.VerifyNotify`, the blocklist loop and the key hooks (all chained in `main.go`); it
  only inserts `webhook_deliveries` rows — no network I/O, no returned errors (fail-open, like
  notifications). `Dispatcher` drains that outbox: HMAC-signs, POSTs, retries on its own
  `Schedule`. There is no 'sending' claim state — a single loop finishes each batch before
  the next; read the comment on `store.DueWebhookDeliveries` before adding a second
  dispatcher. `webhook.Events` is the one catalog the admin form and validation share;
  adding an event means adding it there, an `Emitter` method, and a row in the README table.
  Webhooks are managed on `/admin/webhooks` (`admin/webhooks.go`).
- **`internal/config`** — all configuration is env vars read once at startup; five are
  required and missing any of them is a hard exit (see README's Configuration table for the
  full list and defaults).

`cmd/seed-demo` is a standalone dev tool (not part of the shipped image) that seeds a scratch
SQLite DB with fake domains/keys/emails for taking admin UI screenshots.

## Conventions worth knowing before editing

- Money-quote invariants live in comments near the code they constrain (retry/timeout budgets
  in `delivery/worker.go` and `delivery/sender.go`, indeterminate-DNS handling in `dnscheck.go`
  /`main.go`/`admin.go`, the idempotency race in `api.go`). Read the existing comment before
  changing a related constant or control-flow branch — they usually explain a non-obvious
  reason a value is what it is.
- The send gate is `Domain.CanSend()`, not `Domain.Verified()`: a relayed domain's SPF/DKIM
  belong to the provider, so doevoe's DNS check isn't required for it and it is gated on a
  configured provider key instead. `Verified()` still means "doevoe's own records are in
  place" and is what the blacklist checks and the DMARC own-failure alert key on.
- Fail-closed vs fail-open is deliberate per case: sending is fail-closed on unverified domains
  (403) and on indeterminate DNS checks (skip persisting, keep prior state); notifications are
  fail-open/fail-safe (skip silently if the system domain isn't verified, never blocking the
  underlying operation like key creation).
- From/To addresses are parsed with `net/mail.ParseAddress`; the bare address is used for the
  SMTP envelope, MX routing, and the from-domain check, while the display name (`"Name <addr>"`)
  is preserved in the `from_name`/`to_name` columns and rendered into the `From`/`To` headers by
  `delivery.FormatAddress` (via `net/mail`, RFC 2047-encoded, injection-safe). Never put a
  display name in `from_addr`/`to_addr` — those are the routing addresses.
- Every `POST /api/v1/emails` validation happens before the domain/DKIM/queue lookups it's
  cheaper to fail fast on, and specifically before anything that would leave a permanently
  unsendable email sitting in the queue. `internal/send` is the single ingress for both the
  JSON API and the MCP server, so validation added there covers every surface at once —
  including `delivery.ValidateAttachment`, which is deliberately the same check `BuildMessage`
  runs.
- Attachment bytes are loaded per delivery attempt (`worker.process` -> `ListAttachments`),
  never carried in memory between attempts: `BuildMessage` runs on every attempt, so a retry
  hours later — or in a different process — has to re-read them from the DB.
- Attachment filenames, content types and content ids end up in MIME headers, so they get the
  same CR/LF rejection as header values; non-ASCII filenames are RFC 2231-encoded by
  `mime.FormatMediaType`. The `Content-Transfer-Encoding` / `Content-Disposition` /
  `Content-ID` part headers are in `reservedHeaders` for the same reason `Content-Type` is.
