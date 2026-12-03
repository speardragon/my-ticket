package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

type contextKey struct{}
type runnerKey struct{}
type runKey struct{}
type sessionKey struct{}

// HasSession reports whether the actor authenticated with a human login cookie.
func HasSession(ctx context.Context) bool { ok, _ := ctx.Value(sessionKey{}).(bool); return ok }

// ActorID returns the authenticated actor, or an empty string when unauthenticated.
func ActorID(ctx context.Context) string { id, _ := ctx.Value(contextKey{}).(string); return id }

// RunID returns the run a run token belongs to; other credentials have none.
func RunID(ctx context.Context) string { id, _ := ctx.Value(runKey{}).(string); return id }

// RunnerID returns the runner authenticated on a /api/runner/ route.
func RunnerID(ctx context.Context) string { id, _ := ctx.Value(runnerKey{}).(string); return id }

// RunnerPath reports routes that accept only runner tokens.
func RunnerPath(path string) bool {
	return strings.HasPrefix(path, "/api/runner/") || path == "/api/runner"
}

const (
	// SessionLifetime is how long a web session stays valid after its last use (SPEC §13).
	SessionLifetime = 30 * 24 * time.Hour
	// sessionRefreshAfter keeps the write to one per day instead of one per request.
	sessionRefreshAfter = 24 * time.Hour
	// cookieLifetime is longer than any session so the stored expiry, not the browser, ends a session.
	// A page that only opens the WebSocket never receives a fresh cookie it could rely on.
	cookieLifetime = 400 * 24 * time.Hour
	loginWindow    = time.Minute
	loginFailures  = 5
	// sessionTimeFormat is fixed width so stored expiries compare correctly as text.
	sessionTimeFormat = "2006-01-02T15:04:05.000Z"
)

type Auth struct {
	db       *sql.DB
	password []byte
	key      []byte
	now      func() time.Time
	mu       sync.Mutex
	attempts []time.Time
	streamMu sync.Mutex
	streams  map[string]map[*http.Request]context.CancelFunc
	// streamCheck is how often a stream opened with a token checks that
	// the token still works; deleting it has no other way to reach the stream.
	streamCheck time.Duration
}

func New(db *sql.DB, passwordHash, sessionKey string) (*Auth, error) {
	if _, err := bcrypt.Cost([]byte(passwordHash)); err != nil {
		return nil, errors.New("invalid MT_PASSWORD_HASH")
	}
	if len(sessionKey) < 32 {
		return nil, errors.New("MT_SESSION_KEY must contain at least 32 bytes")
	}
	return &Auth{db: db, password: []byte(passwordHash), key: []byte(sessionKey), now: time.Now, streams: make(map[string]map[*http.Request]context.CancelFunc), streamCheck: 10 * time.Second}, nil
}

func (a *Auth) hash(value string) []byte {
	h := hmac.New(sha256.New, a.key)
	h.Write([]byte(value))
	return h.Sum(nil)
}

// Hash returns the stored form of a token.
func (a *Auth) Hash(value string) []byte { return a.hash(value) }

// NewSecret returns a random token value.
func NewSecret() (string, error) { return secret() }

func secret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func jsonResponse(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func decode(w http.ResponseWriter, r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	return d.Decode(v)
}

func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host == r.Host && (u.Scheme == "https" || u.Scheme == "http")
}

// reserveAttempt records a login attempt and reports whether the failure budget still allowed it.
func (a *Auth) reserveAttempt(now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	kept := a.attempts[:0]
	for _, t := range a.attempts {
		if now.Sub(t) < loginWindow {
			kept = append(kept, t)
		}
	}
	a.attempts = kept
	if len(a.attempts) >= loginFailures {
		return false
	}
	a.attempts = append(a.attempts, now)
	return true
}

func (a *Auth) releaseAttempt(at time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, t := range a.attempts {
		if t.Equal(at) {
			a.attempts = append(a.attempts[:i], a.attempts[i+1:]...)
			return
		}
	}
}

func (a *Auth) Login(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	// The limit is global: behind the reverse proxy every client has the proxy's address, so per-address counting would not tell them apart.
	// Only failures count. The slot is taken before the slow password check so parallel guesses cannot all slip through,
	// and it is given back when the password is right so daily use never runs out of attempts.
	now := a.now()
	if !a.reserveAttempt(now) {
		http.Error(w, "too many attempts", 429)
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if decode(w, r, &body) != nil || bcrypt.CompareHashAndPassword(a.password, []byte(body.Password)) != nil {
		http.Error(w, "unauthorized", 401)
		return
	}
	a.releaseAttempt(now)
	value, err := secret()
	if err != nil {
		http.Error(w, "internal error", 500)
		return
	}
	id, err := uuid.NewV7()
	if err != nil {
		http.Error(w, "internal error", 500)
		return
	}
	_, err = a.db.ExecContext(r.Context(), "INSERT INTO sessions(id, hash, expires_at) VALUES (?, ?, ?)", id.String(), a.hash(value), now.Add(SessionLifetime).UTC().Format(sessionTimeFormat))
	if err != nil {
		http.Error(w, "internal error", 500)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "mt_session", Value: value, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, Expires: now.Add(cookieLifetime)})
	w.WriteHeader(http.StatusNoContent)
}

func (a *Auth) Logout(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if cookie, err := r.Cookie("mt_session"); err == nil {
		hash := a.hash(cookie.Value)
		a.streamMu.Lock()
		defer a.streamMu.Unlock()
		if _, err := a.db.ExecContext(r.Context(), "DELETE FROM sessions WHERE hash=?", hash); err != nil {
			slog.ErrorContext(r.Context(), "revoke session", "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		for _, cancel := range a.streams[string(hash)] {
			cancel()
		}
		delete(a.streams, string(hash))
	}
	http.SetCookie(w, &http.Cookie{Name: "mt_session", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (a *Auth) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api" || r.URL.Path == "/api/health" || r.URL.Path == "/api/login" || r.URL.Path == "/api/logout" {
			next.ServeHTTP(w, r)
			return
		}
		if RunnerPath(r.URL.Path) {
			// Runner tokens never act as an actor, and actor credentials never act as a runner.
			var id string
			if token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && token != "" {
				_ = a.db.QueryRowContext(r.Context(), `SELECT id FROM runners WHERE token_hash=? AND deleted_at IS NULL`, a.hash(token)).Scan(&id)
			}
			if id == "" {
				http.Error(w, "unauthorized", 401)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), runnerKey{}, id)))
			return
		}
		var id string
		var run sql.NullString
		var session bool
		if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			hash := a.hash(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
			var scope sql.NullString
			_ = a.db.QueryRowContext(r.Context(), scopedTokenQuery, hash).Scan(&id, &run, &scope)
			if scope.String == ScopeMCP && !mcpCall(r.Context()) {
				id = ""
			}
			if id != "" && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				ctx, cancel := context.WithCancel(r.Context())
				defer cancel()
				go a.watchToken(ctx, cancel, hash)
				r = r.WithContext(ctx)
			}
		} else if cookie, err := r.Cookie("mt_session"); err == nil {
			stream := strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
			if (r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions || stream) && !sameOrigin(r) {
				http.Error(w, "forbidden", 403)
				return
			}
			hash := a.hash(cookie.Value)
			if stream {
				a.streamMu.Lock()
			}
			now := a.now()
			var expires string
			_ = a.db.QueryRowContext(r.Context(), `SELECT a.id, s.expires_at FROM sessions s JOIN actors a ON a.kind='human' AND a.deleted_at IS NULL WHERE s.hash=? AND s.deleted_at IS NULL AND s.expires_at > ? LIMIT 1`, hash, now.UTC().Format(sessionTimeFormat)).Scan(&id, &expires)
			if id != "" {
				session = true
				a.extendSession(r.Context(), hash, expires, now)
			}
			if stream {
				if id != "" {
					ctx, cancel := context.WithCancel(r.Context())
					key, request := string(hash), r
					if a.streams[key] == nil {
						a.streams[key] = make(map[*http.Request]context.CancelFunc)
					}
					a.streams[key][request] = cancel
					defer func() {
						cancel()
						a.streamMu.Lock()
						defer a.streamMu.Unlock()
						delete(a.streams[key], request)
						if len(a.streams[key]) == 0 {
							delete(a.streams, key)
						}
					}()
					r = r.WithContext(ctx)
				}
				a.streamMu.Unlock()
			}
		}
		if id == "" {
			http.Error(w, "unauthorized", 401)
			return
		}
		ctx := context.WithValue(r.Context(), contextKey{}, id)
		if session {
			ctx = context.WithValue(ctx, sessionKey{}, true)
		}
		if run.Valid {
			ctx = context.WithValue(ctx, runKey{}, run.String)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

const tokenQuery = `SELECT t.actor_id, t.run_id FROM api_tokens t JOIN actors a ON a.id=t.actor_id WHERE t.hash=? AND t.deleted_at IS NULL AND a.deleted_at IS NULL`
const scopedTokenQuery = `SELECT t.actor_id, t.run_id, t.scope FROM api_tokens t JOIN actors a ON a.id=t.actor_id WHERE t.hash=? AND t.deleted_at IS NULL AND a.deleted_at IS NULL`

// watchToken ends a token's stream once the token is deleted, its run ended
// or its actor removed. A database error is not a revocation.
func (a *Auth) watchToken(ctx context.Context, cancel context.CancelFunc, hash []byte) {
	ticker := time.NewTicker(a.streamCheck)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		var id string
		var run sql.NullString
		err := a.db.QueryRowContext(ctx, tokenQuery, hash).Scan(&id, &run)
		if errors.Is(err, sql.ErrNoRows) {
			cancel()
			return
		}
	}
}

// extendSession slides the expiry forward while the session is in use. A failed refresh is only logged: the session is still valid and a busy database must not fail a read.
func (a *Auth) extendSession(ctx context.Context, hash []byte, expires string, now time.Time) {
	if until, err := time.Parse(time.RFC3339Nano, expires); err == nil && until.Sub(now) >= SessionLifetime-sessionRefreshAfter {
		return
	}
	if _, err := a.db.ExecContext(ctx, `UPDATE sessions SET expires_at=? WHERE hash=? AND deleted_at IS NULL`, now.Add(SessionLifetime).UTC().Format(sessionTimeFormat), hash); err != nil {
		slog.WarnContext(ctx, "extend session", "error", err)
	}
}

func (a *Auth) Tokens(w http.ResponseWriter, r *http.Request) {
	var kind string
	if err := a.db.QueryRowContext(r.Context(), `SELECT kind FROM actors WHERE id=? AND deleted_at IS NULL`, ActorID(r.Context())).Scan(&kind); err != nil || kind != "human" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	switch r.Method {
	case http.MethodGet:
		rows, err := a.db.QueryContext(r.Context(), `SELECT id, actor_id FROM api_tokens WHERE deleted_at IS NULL AND actor_id IS NOT NULL AND run_id IS NULL ORDER BY id`)
		if err != nil {
			http.Error(w, "internal error", 500)
			return
		}
		defer rows.Close()
		tokens := []map[string]string{}
		for rows.Next() {
			var id, actor string
			if rows.Scan(&id, &actor) != nil {
				http.Error(w, "internal error", 500)
				return
			}
			tokens = append(tokens, map[string]string{"id": id, "actor_id": actor})
		}
		if rows.Err() != nil {
			http.Error(w, "internal error", 500)
			return
		}
		jsonResponse(w, 200, tokens)
	case http.MethodPost:
		var body struct {
			ActorID string `json:"actor_id"`
		}
		if decode(w, r, &body) != nil || body.ActorID == "" {
			http.Error(w, "bad request", 400)
			return
		}
		value, err := secret()
		if err != nil {
			http.Error(w, "internal error", 500)
			return
		}
		id, err := uuid.NewV7()
		if err != nil {
			http.Error(w, "internal error", 500)
			return
		}
		result, err := a.db.ExecContext(r.Context(), `INSERT INTO api_tokens(id,hash,actor_id) SELECT ?,?,id FROM actors WHERE id=? AND deleted_at IS NULL`, id.String(), a.hash(value), body.ActorID)
		if err != nil {
			http.Error(w, "internal error", 500)
			return
		}
		n, _ := result.RowsAffected()
		if n == 0 {
			http.Error(w, "actor not found", 404)
			return
		}
		jsonResponse(w, 201, map[string]string{"id": id.String(), "actor_id": body.ActorID, "token": value})
	case http.MethodDelete:
		id := strings.TrimPrefix(r.URL.Path, "/api/tokens/")
		if id == "" || id == r.URL.Path {
			http.Error(w, "bad request", 400)
			return
		}
		result, err := a.db.ExecContext(r.Context(), `UPDATE api_tokens SET deleted_at=? WHERE id=? AND deleted_at IS NULL`, time.Now().UTC().Format(time.RFC3339Nano), id)
		if err != nil {
			http.Error(w, "internal error", 500)
			return
		}
		n, _ := result.RowsAffected()
		if n == 0 {
			http.Error(w, "not found", 404)
			return
		}
		w.WriteHeader(204)
	default:
		http.Error(w, "method not allowed", 405)
	}
}
