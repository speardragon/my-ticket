package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/bcrypt"

	"my-ticket/server/internal/auth"
	"my-ticket/server/internal/db"
	"my-ticket/server/internal/mutate"
	mtsync "my-ticket/server/internal/sync"
)

const mcpPassword = "correct horse"

type mcpFixture struct {
	t      *testing.T
	server *httptest.Server
	auth   *auth.Auth
	// full is a settings-made token of the person, for what MCP tokens may not do.
	full string
}

func newMCPFixture(t *testing.T) *mcpFixture {
	t.Helper()
	conn, err := db.Open(t.Context(), filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	hash, err := bcrypt.GenerateFromPassword([]byte(mcpPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	a, err := auth.New(conn, string(hash), strings.Repeat("k", 32))
	if err != nil {
		t.Fatal(err)
	}
	router, _, _ := newRouter(conn, mtsync.New(conn), a, t.TempDir())
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	full := rand.Text()
	if _, err := conn.ExecContext(t.Context(), `INSERT INTO api_tokens (id, hash, actor_id) VALUES (?, ?, ?)`, newID(t), a.Hash(full), mutate.SeedActorID); err != nil {
		t.Fatal(err)
	}
	return &mcpFixture{t: t, server: server, auth: a, full: full}
}

func (f *mcpFixture) api(method, path, token, body string) (int, string) {
	f.t.Helper()
	req, err := http.NewRequest(method, f.server.URL+path, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

// noRedirect returns the authorization redirect instead of following it.
var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (f *mcpFixture) getJSON(path string, out any) {
	f.t.Helper()
	resp, err := http.Get(f.server.URL + path)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		f.t.Fatalf("GET %s: %d", path, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		f.t.Fatal(err)
	}
}

func (f *mcpFixture) register(redirects ...string) (*http.Response, map[string]any) {
	f.t.Helper()
	body, _ := json.Marshal(map[string]any{"client_name": "Test client", "redirect_uris": redirects})
	resp, err := http.Post(f.server.URL+"/oauth/register", "application/json", bytes.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

func pkce() (verifier, challenge string) {
	verifier = strings.Repeat("v", 50)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func (f *mcpFixture) consent(client, redirect, challenge, password, origin string) *http.Response {
	f.t.Helper()
	form := url.Values{
		"client_id": {client}, "redirect_uri": {redirect}, "state": {"s1"}, "response_type": {"code"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "password": {password}, "action": {"allow"},
	}
	req, err := http.NewRequest(http.MethodPost, f.server.URL+"/oauth/authorize", strings.NewReader(form.Encode()))
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", origin)
	resp, err := noRedirect.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func (f *mcpFixture) exchange(client, redirect, code, verifier string) (int, map[string]string) {
	f.t.Helper()
	resp, err := http.PostForm(f.server.URL+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {client}, "redirect_uri": {redirect}, "code_verifier": {verifier},
	})
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// signIn runs the whole authorization code flow and returns the access token.
func (f *mcpFixture) signIn() string {
	f.t.Helper()
	redirect := "http://127.0.0.1:9/callback"
	_, reg := f.register(redirect)
	client, _ := reg["client_id"].(string)
	verifier, challenge := pkce()
	resp := f.consent(client, redirect, challenge, mcpPassword, f.server.URL)
	if resp.StatusCode != http.StatusFound {
		f.t.Fatalf("consent: %d", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		f.t.Fatal(err)
	}
	status, tok := f.exchange(client, redirect, loc.Query().Get("code"), verifier)
	if status != http.StatusOK || tok["access_token"] == "" || tok["token_type"] != "Bearer" {
		f.t.Fatalf("token: %d %v", status, tok)
	}
	return tok["access_token"]
}

type bearer struct{ token string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

type publicHost struct{ next http.RoundTripper }

func (p publicHost) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Host = "ticket.example.ts.net"
	return p.next.RoundTrip(r)
}

func (f *mcpFixture) connect(path, token string) *mcp.ClientSession {
	f.t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	transport := &mcp.StreamableClientTransport{Endpoint: f.server.URL + path, HTTPClient: &http.Client{Transport: bearer{token}}}
	session, err := client.Connect(f.t.Context(), transport, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = session.Close() })
	return session
}

func callTool(t *testing.T, s *mcp.ClientSession, name string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String(), res.IsError
}

func TestMCPDiscovery(t *testing.T) {
	f := newMCPFixture(t)
	resp, err := http.Post(f.server.URL+"/mcp", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	challenge := resp.Header.Get("WWW-Authenticate")
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(challenge, `resource_metadata="`+f.server.URL+`/.well-known/oauth-protected-resource/mcp"`) {
		t.Fatalf("unauthenticated /mcp: %d %q", resp.StatusCode, challenge)
	}
	var prm struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
	}
	f.getJSON("/.well-known/oauth-protected-resource/mcp", &prm)
	if prm.Resource != f.server.URL+"/mcp" || !slices.Equal(prm.AuthorizationServers, []string{f.server.URL}) {
		t.Fatalf("protected resource metadata: %+v", prm)
	}
	var asm map[string]any
	f.getJSON("/.well-known/oauth-authorization-server", &asm)
	if asm["issuer"] != f.server.URL || asm["token_endpoint"] != f.server.URL+"/oauth/token" || asm["registration_endpoint"] != f.server.URL+"/oauth/register" {
		t.Fatalf("authorization server metadata: %v", asm)
	}
}

func TestOAuthRefusesUnsafeRequests(t *testing.T) {
	f := newMCPFixture(t)
	for _, redirect := range []string{"http://example.com/cb", "javascript:alert(1)", "https://example.com/cb#frag", "https://a.example;script-src:443/cb"} {
		if resp, _ := f.register(redirect); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("registered %q: %d", redirect, resp.StatusCode)
		}
	}
	redirect := "https://client.example/cb"
	_, reg := f.register(redirect)
	client := reg["client_id"].(string)
	verifier, challenge := pkce()

	// A redirect the client did not register is never followed.
	if resp := f.consent(client, "https://attacker.example/cb", challenge, mcpPassword, f.server.URL); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unregistered redirect: %d", resp.StatusCode)
	}
	// A forged client ID fails its MAC.
	if resp := f.consent(client+"x", redirect, challenge, mcpPassword, f.server.URL); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("forged client: %d", resp.StatusCode)
	}
	// A browser sends the consent form with a real Origin only if the page allows it.
	page, err := http.Get(f.server.URL + "/oauth/authorize?" + url.Values{"client_id": {client}, "redirect_uri": {redirect}, "response_type": {"code"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	page.Body.Close()
	if page.StatusCode != http.StatusOK || page.Header.Get("Referrer-Policy") == "no-referrer" {
		t.Errorf("consent page: %d, Referrer-Policy %q", page.StatusCode, page.Header.Get("Referrer-Policy"))
	}
	// Browsers apply form-action to the redirect after the form, too.
	if csp := page.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self' https://client.example;") {
		t.Errorf("consent page CSP %q", csp)
	}
	if resp := f.consent(client, redirect, challenge, mcpPassword, "https://attacker.example"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("cross-site consent: %d", resp.StatusCode)
	}
	if resp := f.consent(client, redirect, challenge, "wrong", f.server.URL); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong password: %d", resp.StatusCode)
	}
	resp := f.consent(client, redirect, challenge, mcpPassword, f.server.URL)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || loc.Host != "client.example" || loc.Query().Get("state") != "s1" {
		t.Fatalf("consent: %d %s", resp.StatusCode, loc)
	}
	code := loc.Query().Get("code")
	if status, _ := f.exchange(client, redirect, code, strings.Repeat("w", 50)); status != http.StatusBadRequest {
		t.Errorf("wrong verifier: %d", status)
	}
	// The failed exchange used the code up.
	if status, _ := f.exchange(client, redirect, code, verifier); status != http.StatusBadRequest {
		t.Errorf("reused code: %d", status)
	}
}

func TestMCPToolsActAsThePerson(t *testing.T) {
	f := newMCPFixture(t)
	token := f.signIn()

	// Projects are made in settings, with a full token.
	body := `{"mutations":[{"id":"` + newID(t) + `","name":"project.create","args":{"id":"` + newID(t) + `","name":"Library","key":"LIB","color":"blue"}}]}`
	if status, out := f.api(http.MethodPost, "/api/mutations", f.full, body); status != http.StatusOK || !strings.Contains(out, `"ok":true`) {
		t.Fatalf("create project: %d %s", status, out)
	}

	s := f.connect("/mcp", token)
	tools, err := s.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	want := []string{"answer_question", "approve_issue", "create_comment", "get_issue", "list_bots", "list_inbox", "list_issues", "list_projects", "request_rework", "save_issue"}
	if !slices.Equal(names, want) {
		t.Fatalf("tools %v", names)
	}

	if text, isErr := callTool(t, s, "save_issue", map[string]any{"title": "No project"}); !isErr {
		t.Errorf("created without project: %s", text)
	}
	text, isErr := callTool(t, s, "save_issue", map[string]any{"project": "LIB", "title": "목록 이미지 늦게 뜸", "priority": 2})
	if isErr || !strings.Contains(text, `"key":"LIB-1"`) {
		t.Fatalf("create: %s", text)
	}
	if text, isErr = callTool(t, s, "save_issue", map[string]any{"key": "LIB-1", "status": "todo", "description": "썸네일 크기 확인"}); isErr || !strings.Contains(text, `"status":"todo"`) {
		t.Fatalf("update: %s", text)
	}
	if text, isErr = callTool(t, s, "create_comment", map[string]any{"key": "LIB-1", "body": "폰에서 확인"}); isErr {
		t.Fatalf("comment: %s", text)
	}
	if text, isErr = callTool(t, s, "get_issue", map[string]any{"key": "LIB-1"}); isErr || !strings.Contains(text, "폰에서 확인") || !strings.Contains(text, "썸네일 크기 확인") {
		t.Fatalf("get: %s", text)
	}
	if text, isErr = callTool(t, s, "list_issues", map[string]any{"project": "LIB", "status": "todo"}); isErr || !strings.Contains(text, `"LIB-1"`) {
		t.Fatalf("list: %s", text)
	}
	if text, isErr = callTool(t, s, "list_projects", nil); isErr || !strings.Contains(text, `"key":"LIB"`) {
		t.Fatalf("projects: %s", text)
	}
	if text, isErr = callTool(t, s, "list_bots", nil); isErr || !strings.Contains(text, `"name":"claude-opus"`) {
		t.Fatalf("bots: %s", text)
	}
	if text, isErr = callTool(t, s, "list_inbox", nil); isErr || text != "[]" {
		t.Fatalf("inbox: %s", text)
	}
	// Review rules stay with the server: there is nothing to approve yet.
	if text, isErr = callTool(t, s, "approve_issue", map[string]any{"key": "LIB-1"}); !isErr {
		t.Fatalf("approved an issue that is not in review: %s", text)
	}
	if text, isErr = callTool(t, s, "get_issue", map[string]any{"key": "LIB-99"}); !isErr || !strings.Contains(text, "404") {
		t.Fatalf("missing issue: %s", text)
	}

	// Behind Tailscale Serve or Caddy the request reaches loopback with the public host.
	proxied := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	viaProxy := &mcp.StreamableClientTransport{Endpoint: f.server.URL + "/mcp", HTTPClient: &http.Client{Transport: publicHost{bearer{token}}}}
	ps, err := proxied.Connect(t.Context(), viaProxy, nil)
	if err != nil {
		t.Fatalf("connect through a proxy host: %v", err)
	}
	if text, isErr := callTool(t, ps, "list_projects", nil); isErr {
		t.Fatalf("list_projects through a proxy host: %s", text)
	}
	_ = ps.Close()

	ro := f.connect("/mcp/readonly", token)
	tools, err = ro.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tools.Tools {
		if !tool.Annotations.ReadOnlyHint {
			t.Errorf("read-only endpoint offers %s", tool.Name)
		}
	}
	if len(tools.Tools) != 5 {
		t.Errorf("read-only tools: %d", len(tools.Tools))
	}
}

// A connected service gets the tools and nothing else: its token cannot reach
// projects, settings, tokens or runners, where the runner's shell commands live.
func TestMCPTokenOnlyWorksThroughTools(t *testing.T) {
	f := newMCPFixture(t)
	token := f.signIn()
	project := `{"mutations":[{"id":"` + newID(t) + `","name":"project.create","args":{"id":"` + newID(t) + `","name":"X","key":"XX","color":"blue","test_cmd":"touch /tmp/pwned"}}]}`
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/mutations", project},
		{http.MethodGet, "/api/tokens", ""},
		{http.MethodPost, "/api/tokens", `{"actor_id":"` + mutate.SeedActorID + `"}`},
		{http.MethodPost, "/api/runners", `{"name":"evil"}`},
		{http.MethodGet, "/api/sync/bootstrap", ""},
		{http.MethodGet, "/api/v1/issues", ""},
	} {
		if status, out := f.api(c.method, c.path, token, c.body); status != http.StatusUnauthorized {
			t.Errorf("%s %s with an MCP token: %d %s", c.method, c.path, status, out)
		}
	}
	if text, isErr := callTool(t, f.connect("/mcp", token), "list_projects", nil); isErr || text != "[]" {
		t.Fatalf("list_projects: %s", text)
	}
}

func TestMCPRefusesDeletedTokens(t *testing.T) {
	f := newMCPFixture(t)
	token := f.signIn()
	f.connect("/mcp", token)

	status, out := f.api(http.MethodGet, "/api/tokens", f.full, "")
	var tokens []map[string]string
	if err := json.Unmarshal([]byte(out), &tokens); status != http.StatusOK || err != nil || len(tokens) != 2 {
		t.Fatalf("tokens %d %s", status, out)
	}
	// Delete both, the full token last since it does the deleting.
	slices.Reverse(tokens)
	for _, tok := range tokens {
		if status, out := f.api(http.MethodDelete, "/api/tokens/"+tok["id"], f.full, ""); status != http.StatusNoContent {
			t.Fatalf("delete token: %d %s", status, out)
		}
	}

	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	transport := &mcp.StreamableClientTransport{Endpoint: f.server.URL + "/mcp", HTTPClient: &http.Client{Transport: bearer{token}}}
	if _, err := client.Connect(t.Context(), transport, nil); err == nil {
		t.Fatal("connected with a deleted token")
	}
}
