package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

// OAuth is the authorization server that lets MCP clients (SPEC §18) sign in
// with the one password and receive an ordinary API token. It follows the MCP
// authorization spec: OAuth 2.1 with PKCE and dynamic client registration.
//
// Clients are not stored: the client ID carries its redirect URIs and a MAC,
// so registration cannot grow the database. Authorization codes live in memory
// for a minute; a restart only makes a pending sign-in start over.
type OAuth struct {
	a *Auth
	// publicURL overrides the issuer and resource URLs (MT_PUBLIC_URL). Without
	// it they come from the request, which is right behind Tailscale Serve and Funnel.
	publicURL string
	now       func() time.Time
	mu        sync.Mutex
	codes     map[string]oauthCode
}

type oauthCode struct {
	client, redirect, challenge string
	expires                     time.Time
}

type oauthClient struct {
	Redirects []string `json:"r"`
	Name      string   `json:"n,omitempty"`
}

const (
	codeLifetime    = time.Minute
	maxRedirectURIs = 5
	maxRedirectLen  = 512
	maxClientName   = 100
)

// OAuth returns the authorization server. publicURL may be empty.
func (a *Auth) OAuth(publicURL string) *OAuth {
	return &OAuth{a: a, publicURL: strings.TrimRight(publicURL, "/"), now: time.Now, codes: make(map[string]oauthCode)}
}

// BaseURL is the URL clients reach this server at.
func (o *OAuth) BaseURL(r *http.Request) string {
	if o.publicURL != "" {
		return o.publicURL
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func publicCORS(w http.ResponseWriter, r *http.Request, methods string) bool {
	// Browser-based MCP clients discover and register cross-origin. These
	// responses carry no cookie-based authority, so any origin is safe.
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", methods+", OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, MCP-Protocol-Version")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	return false
}

// Metadata serves RFC 8414 authorization server metadata.
func (o *OAuth) Metadata(w http.ResponseWriter, r *http.Request) {
	if publicCORS(w, r, "GET") {
		return
	}
	base := o.BaseURL(r)
	jsonResponse(w, http.StatusOK, map[string]any{
		"issuer":                                base,
		"authorization_endpoint":                base + "/oauth/authorize",
		"token_endpoint":                        base + "/oauth/token",
		"registration_endpoint":                 base + "/oauth/register",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
	})
}

// ResourceMetadata serves RFC 9728 protected resource metadata for /mcp and
// /mcp/readonly, at /.well-known/oauth-protected-resource[/mcp[/readonly]].
func (o *OAuth) ResourceMetadata(w http.ResponseWriter, r *http.Request) {
	if publicCORS(w, r, "GET") {
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/.well-known/oauth-protected-resource")
	if path == "" {
		path = "/mcp"
	}
	if path != "/mcp" && path != "/mcp/readonly" {
		http.NotFound(w, r)
		return
	}
	base := o.BaseURL(r)
	jsonResponse(w, http.StatusOK, map[string]any{
		"resource":                 base + path,
		"authorization_servers":    []string{base},
		"bearer_methods_supported": []string{"header"},
		"resource_name":            "my-ticket",
	})
}

// ResourceMetadataURL is the URL an unauthenticated MCP request is pointed to.
func (o *OAuth) ResourceMetadataURL(r *http.Request) string {
	return o.BaseURL(r) + "/.well-known/oauth-protected-resource" + r.URL.Path
}

func oauthError(w http.ResponseWriter, status int, code, description string) {
	jsonResponse(w, status, map[string]string{"error": code, "error_description": description})
}

// The consent page's CSP names the redirect host, so url.Parse's looser host (it lets ';' through) is not enough.
var redirectHost = regexp.MustCompile(`^(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::[0-9]+)?$`)

// validRedirect accepts HTTPS, and HTTP only to the loopback address, as OAuth 2.1 requires.
func validRedirect(raw string) bool {
	if len(raw) > maxRedirectLen {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || !redirectHost.MatchString(u.Host) || u.Fragment != "" || u.User != nil {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

func (o *OAuth) clientMAC(payload string) []byte {
	h := hmac.New(sha256.New, o.a.key)
	h.Write([]byte("oauth-client\x00" + payload))
	return h.Sum(nil)
}

func (o *OAuth) clientID(c oauthClient) (string, error) {
	data, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(data)
	return payload + "." + base64.RawURLEncoding.EncodeToString(o.clientMAC(payload)), nil
}

func (o *OAuth) client(id string) (oauthClient, bool) {
	payload, mac, ok := strings.Cut(id, ".")
	if !ok {
		return oauthClient{}, false
	}
	got, err := base64.RawURLEncoding.DecodeString(mac)
	if err != nil || !hmac.Equal(got, o.clientMAC(payload)) {
		return oauthClient{}, false
	}
	data, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return oauthClient{}, false
	}
	var c oauthClient
	if json.Unmarshal(data, &c) != nil || len(c.Redirects) == 0 {
		return oauthClient{}, false
	}
	return c, true
}

func (c oauthClient) allows(redirect string) bool {
	for _, r := range c.Redirects {
		if r == redirect {
			return true
		}
	}
	return false
}

// Register implements RFC 7591 dynamic client registration for public clients.
func (o *OAuth) Register(w http.ResponseWriter, r *http.Request) {
	if publicCORS(w, r, "POST") {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		RedirectURIs            []string `json:"redirect_uris"`
		ClientName              string   `json:"client_name"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
		GrantTypes              []string `json:"grant_types"`
		ResponseTypes           []string `json:"response_types"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	// Clients send other RFC 7591 fields (logo_uri, scope, ...); they are ignored.
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "body must be JSON")
		return
	}
	if len(body.RedirectURIs) == 0 || len(body.RedirectURIs) > maxRedirectURIs {
		oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", "give 1 to 5 redirect_uris")
		return
	}
	for _, u := range body.RedirectURIs {
		if !validRedirect(u) {
			oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uris must be https, or http on loopback")
			return
		}
	}
	if m := body.TokenEndpointAuthMethod; m != "" && m != "none" {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "only public clients (token_endpoint_auth_method none) are supported")
		return
	}
	for _, g := range body.GrantTypes {
		if g != "authorization_code" && g != "refresh_token" {
			oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "only the authorization_code grant is supported")
			return
		}
	}
	name := strings.TrimSpace(body.ClientName)
	if len([]rune(name)) > maxClientName {
		name = string([]rune(name)[:maxClientName])
	}
	id, err := o.clientID(oauthClient{Redirects: body.RedirectURIs, Name: name})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	jsonResponse(w, http.StatusCreated, map[string]any{
		"client_id":                  id,
		"client_id_issued_at":        o.now().Unix(),
		"client_name":                name,
		"redirect_uris":              body.RedirectURIs,
		"token_endpoint_auth_method": "none",
		"grant_types":                []string{"authorization_code"},
		"response_types":             []string{"code"},
	})
}

type authorizeRequest struct {
	ClientID, RedirectURI, State, Challenge, Method, ResponseType string
	client                                                        oauthClient
}

func readAuthorize(v url.Values) authorizeRequest {
	return authorizeRequest{
		ClientID: v.Get("client_id"), RedirectURI: v.Get("redirect_uri"), State: v.Get("state"),
		Challenge: v.Get("code_challenge"), Method: v.Get("code_challenge_method"), ResponseType: v.Get("response_type"),
	}
}

func redirectWith(w http.ResponseWriter, r *http.Request, target string, params url.Values) {
	u, err := url.Parse(target)
	if err != nil {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}
	q := u.Query()
	for k, vs := range params {
		for _, v := range vs {
			q.Add(k, v)
		}
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// Authorize shows the consent page (GET) and checks the password on it (POST).
func (o *OAuth) Authorize(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
	// Not no-referrer: browsers then send "Origin: null" with the form and sameOrigin refuses it.
	w.Header().Set("Referrer-Policy", "same-origin")
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPost {
		if !sameOrigin(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if r.ParseForm() != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
	}
	values := r.URL.Query()
	if r.Method == http.MethodPost {
		values = r.PostForm
	}
	req := readAuthorize(values)
	c, ok := o.client(req.ClientID)
	// Until the redirect URI is known to belong to the client, errors are shown here
	// instead of being sent to an address the attacker chose.
	if !ok || !c.allows(req.RedirectURI) {
		o.page(w, http.StatusBadRequest, consentPage{Error: "연결 요청이 올바르지 않습니다. 연결을 처음부터 다시 시작하세요."})
		return
	}
	req.client = c
	// form-action also governs where the form's redirect may go, so the
	// client's registered redirect origin is allowed next to this page.
	if u, err := url.Parse(req.RedirectURI); err == nil {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' "+u.Scheme+"://"+u.Host+"; frame-ancestors 'none'")
	}
	fail := func(code, description string) {
		redirectWith(w, r, req.RedirectURI, url.Values{"error": {code}, "error_description": {description}, "state": {req.State}, "iss": {o.BaseURL(r)}})
	}
	if req.ResponseType != "code" {
		fail("unsupported_response_type", "response_type must be code")
		return
	}
	if req.Method != "S256" || len(req.Challenge) < 43 || len(req.Challenge) > 128 {
		fail("invalid_request", "PKCE with code_challenge_method S256 is required")
		return
	}
	if r.Method == http.MethodGet {
		o.page(w, http.StatusOK, o.consent(req, ""))
		return
	}
	if values.Get("action") != "allow" {
		fail("access_denied", "the person declined")
		return
	}
	now := o.now()
	if !o.a.reserveAttempt(now) {
		o.page(w, http.StatusTooManyRequests, o.consent(req, "시도가 너무 많습니다. 1분 뒤에 다시 시도하세요."))
		return
	}
	if bcrypt.CompareHashAndPassword(o.a.password, []byte(values.Get("password"))) != nil {
		o.page(w, http.StatusUnauthorized, o.consent(req, "비밀번호가 맞지 않습니다."))
		return
	}
	o.a.releaseAttempt(now)
	code, err := secret()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	o.mu.Lock()
	for k, v := range o.codes {
		if now.After(v.expires) {
			delete(o.codes, k)
		}
	}
	o.codes[code] = oauthCode{client: req.ClientID, redirect: req.RedirectURI, challenge: req.Challenge, expires: now.Add(codeLifetime)}
	o.mu.Unlock()
	redirectWith(w, r, req.RedirectURI, url.Values{"code": {code}, "state": {req.State}, "iss": {o.BaseURL(r)}})
}

// Token exchanges an authorization code for an MCP-scoped API token of the
// person. The token does not expire; it is removed like any other, in settings.
func (o *OAuth) Token(w http.ResponseWriter, r *http.Request) {
	if publicCORS(w, r, "POST") {
		return
	}
	w.Header().Set("Pragma", "no-cache")
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if r.ParseForm() != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "body must be form-encoded")
		return
	}
	if g := r.PostForm.Get("grant_type"); g != "authorization_code" {
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "only authorization_code is supported")
		return
	}
	code := r.PostForm.Get("code")
	o.mu.Lock()
	grant, ok := o.codes[code]
	delete(o.codes, code) // single use, even when the rest of the request is wrong
	o.mu.Unlock()
	if !ok || o.now().After(grant.expires) {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "code is invalid or expired")
		return
	}
	verifier := r.PostForm.Get("code_verifier")
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if r.PostForm.Get("client_id") != grant.client || r.PostForm.Get("redirect_uri") != grant.redirect ||
		len(verifier) < 43 || subtle.ConstantTimeCompare([]byte(challenge), []byte(grant.challenge)) != 1 {
		oauthError(w, http.StatusBadRequest, "invalid_grant", "client_id, redirect_uri or code_verifier does not match")
		return
	}
	token, err := o.a.issuePersonToken(r.Context())
	if err != nil {
		slog.ErrorContext(r.Context(), "issue OAuth token", "error", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "could not issue a token")
		return
	}
	jsonResponse(w, http.StatusOK, map[string]string{"access_token": token, "token_type": "Bearer"})
}

// ScopeMCP marks a token issued to an MCP client. /api accepts it only for
// calls the MCP tools make in process, so a connected service gets the tools
// and nothing else: not projects, settings, tokens or runners.
const ScopeMCP = "mcp"

type mcpCallKey struct{}

// WithMCPCall marks an in-process API call made by an MCP tool. Only code in
// this process can set it; a request from outside never carries it.
func WithMCPCall(ctx context.Context) context.Context {
	return context.WithValue(ctx, mcpCallKey{}, true)
}

func mcpCall(ctx context.Context) bool { ok, _ := ctx.Value(mcpCallKey{}).(bool); return ok }

// issuePersonToken makes an MCP-scoped API token for the person, the one human actor.
func (a *Auth) issuePersonToken(ctx context.Context) (string, error) {
	value, err := secret()
	if err != nil {
		return "", err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return "", err
	}
	result, err := a.db.ExecContext(ctx, `INSERT INTO api_tokens(id, hash, actor_id, scope)
		SELECT ?, ?, id, ? FROM actors WHERE kind='human' AND deleted_at IS NULL ORDER BY id LIMIT 1`, id.String(), a.hash(value), ScopeMCP)
	if err != nil {
		return "", err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return "", errors.New("no human actor")
	}
	return value, nil
}

// TokenActor returns the actor of an API token. Run tokens are refused: they
// belong to one bot run and its worktree (SPEC §8.7), not to MCP clients.
func (a *Auth) TokenActor(ctx context.Context, token string) (string, error) {
	var id string
	var run sql.NullString
	err := a.db.QueryRowContext(ctx, tokenQuery, a.hash(token)).Scan(&id, &run)
	if errors.Is(err, sql.ErrNoRows) || err == nil && run.Valid {
		return "", ErrUnknownToken
	}
	if err != nil {
		return "", err
	}
	return id, nil
}

// ErrUnknownToken means the token is missing, deleted or not usable here.
var ErrUnknownToken = errors.New("unknown token")

type consentPage struct {
	Client, Host, Error string
	Fields              map[string]string
}

func (o *OAuth) consent(req authorizeRequest, message string) consentPage {
	host := req.RedirectURI
	if u, err := url.Parse(req.RedirectURI); err == nil {
		host = u.Host
	}
	name := req.client.Name
	if name == "" {
		name = host
	}
	return consentPage{Client: name, Host: host, Error: message, Fields: map[string]string{
		"client_id": req.ClientID, "redirect_uri": req.RedirectURI, "state": req.State,
		"code_challenge": req.Challenge, "code_challenge_method": req.Method, "response_type": req.ResponseType,
	}}
}

func (o *OAuth) page(w http.ResponseWriter, status int, p consentPage) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := consentTemplate.Execute(w, p); err != nil {
		slog.Error("render consent page", "error", err)
	}
}

var consentTemplate = template.Must(template.New("consent").Parse(`<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>my-ticket 연결</title>
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:oklch(0.16 0 0);color:oklch(0.985 0 0);font:14px/20px -apple-system,BlinkMacSystemFont,"SUIT",sans-serif}
main{box-sizing:border-box;width:min(360px,calc(100vw - 32px));padding:24px;border-radius:14px;background:oklch(1 0 0 / 4.5%);border:1px solid oklch(1 0 0 / 11%)}
h1{margin:0 0 8px;font-size:20px;line-height:28px;font-weight:500}
p{margin:0 0 16px;color:oklch(0.72 0 0)}
.host{font-family:ui-monospace,monospace;color:oklch(0.6 0 0)}
.error{color:oklch(0.704 0.191 22.216)}
input[type=password]{box-sizing:border-box;width:100%;height:36px;padding:0 12px;margin:0 0 16px;border-radius:10px;border:1px solid oklch(1 0 0 / 11%);background:transparent;color:inherit;font-size:16px}
/* Allow comes first in the DOM so Enter in the password field allows. */
.row{display:flex;flex-direction:row-reverse;gap:8px}
button{height:36px;padding:0 16px;border-radius:10px;border:1px solid oklch(1 0 0 / 11%);background:transparent;color:inherit;font:inherit}
button[value=allow]{background:oklch(0.94 0 0);color:oklch(0.18 0 0);border:0}
</style></head><body><main>
{{if .Fields}}
<h1>my-ticket 연결</h1>
<p><strong>{{.Client}}</strong>이(가) my-ticket을 쓰려고 합니다. 이슈를 보고, 만들고, 승인할 수 있습니다.<br><span class="host">{{.Host}}</span></p>
{{if .Error}}<p class="error">{{.Error}}</p>{{end}}
<form method="post" action="/oauth/authorize">
{{range $k, $v := .Fields}}<input type="hidden" name="{{$k}}" value="{{$v}}">{{end}}
<input type="password" name="password" placeholder="비밀번호" autocomplete="current-password" autofocus>
<div class="row"><button type="submit" name="action" value="allow">허용</button><button type="submit" name="action" value="deny">취소</button></div>
</form>
{{else}}
<h1>my-ticket 연결</h1>
<p class="error">{{.Error}}</p>
{{end}}
</main></body></html>`))
