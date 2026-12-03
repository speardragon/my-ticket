// Package mcpserver serves my-ticket to MCP clients (SPEC §18).
//
// Tools do not touch the database. Each one calls the REST API (/api/v1 and
// /api/sync/bootstrap) inside the process with the caller's own token, so MCP
// gets the same validation, actor and review rules as the web, REST and mt.
package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"
	sdkauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"my-ticket/server/internal/auth"
)

// TokenActor returns the actor of a token, or an error for a token that may not be used.
type TokenActor func(ctx context.Context, token string) (string, error)

// Handlers are the read-write endpoint (/mcp) and the read-only one (/mcp/readonly).
type Handlers struct {
	Full, ReadOnly http.Handler
}

const tokenKey = "token"

// New builds both endpoints. api is the router that serves /api; metadataURL
// gives the protected resource metadata URL for a request's 401 challenge.
func New(api http.Handler, actor TokenActor, metadataURL func(*http.Request) string, version string) Handlers {
	verify := func(ctx context.Context, token string, _ *http.Request) (*sdkauth.TokenInfo, error) {
		id, err := actor(ctx, token)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", sdkauth.ErrInvalidToken, err)
		}
		// UserID ties a session to its actor; the token is kept for the API calls.
		return &sdkauth.TokenInfo{UserID: id, Extra: map[string]any{tokenKey: token}}, nil
	}
	build := func(readOnly bool) http.Handler {
		name := "my-ticket"
		if readOnly {
			name = "my-ticket-readonly"
		}
		server := mcp.NewServer(&mcp.Implementation{Name: name, Title: "my-ticket", Version: version}, &mcp.ServerOptions{Instructions: instructions})
		t := tools{api: api}
		t.addRead(server)
		if !readOnly {
			t.addWrite(server)
		}
		// Stateless: every request stands alone, so a server restart or a proxy
		// that does not keep connections never breaks a client.
		h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{
			Stateless: true, JSONResponse: true,
			// The SDK refuses loopback requests whose Host is not localhost, but
			// my-ticket sits behind Tailscale Serve or Caddy on loopback, so every
			// request looks like that. DNS rebinding needs a credential the
			// browser adds by itself; every request here needs a bearer token.
			DisableLocalhostProtection: true,
		})
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The metadata URL follows the request's host, so it is built per request.
			sdkauth.RequireBearerToken(verify, &sdkauth.RequireBearerTokenOptions{
				ResourceMetadataURL:    metadataURL(r),
				AllowMissingExpiration: true, // API tokens last until deleted in settings
			})(h).ServeHTTP(w, r)
		})
	}
	return Handlers{Full: build(false), ReadOnly: build(true)}
}

const instructions = `my-ticket is a personal ticket board where bots are the assignees.
Issues are named by project key and number (LIB-22). Statuses: backlog, todo, in_progress, in_review, done, canceled.
Assigning a bot and setting status todo starts a bot run on the owner's Mac. Only do that when asked.
approve_issue merges the bot's branch. Only approve when the person asks.`

type tools struct{ api http.Handler }

// recorder keeps the response of an in-process API call.
type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header { return r.header }
func (r *recorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}
func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.body.Write(b)
}

func (t tools) call(ctx context.Context, req *mcp.CallToolRequest, method, path string, body any) (json.RawMessage, error) {
	var token string
	if req.Extra != nil && req.Extra.TokenInfo != nil {
		token, _ = req.Extra.TokenInfo.Extra[tokenKey].(string)
	}
	if token == "" {
		return nil, errors.New("not authenticated")
	}
	var reader *bytes.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encode request: %w", err)
		}
		reader = bytes.NewReader(data)
	} else {
		reader = bytes.NewReader(nil)
	}
	// chi reuses a route context it finds on the request; the one from the
	// /mcp request would route this call by the wrong path and method.
	ctx = context.WithValue(ctx, chi.RouteCtxKey, (*chi.Context)(nil))
	ctx = auth.WithMCPCall(ctx)
	r, err := http.NewRequestWithContext(ctx, method, path, reader)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	w := &recorder{header: http.Header{}}
	t.api.ServeHTTP(w, r)
	if w.status < 200 || w.status >= 300 {
		var problem struct {
			Detail string `json:"detail"`
		}
		msg := strings.TrimSpace(w.body.String())
		if json.Unmarshal(w.body.Bytes(), &problem) == nil && problem.Detail != "" {
			msg = problem.Detail
		}
		return nil, fmt.Errorf("%d %s: %s", w.status, http.StatusText(w.status), msg)
	}
	return w.body.Bytes(), nil
}

func text(v any) (*mcp.CallToolResult, any, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, nil, fmt.Errorf("encode result: %w", err)
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(data)}}}, nil, nil
}

func raw(data json.RawMessage, err error) (*mcp.CallToolResult, any, error) {
	if err != nil {
		return nil, nil, err
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(data)}}}, nil, nil
}

func issuePath(key string, rest ...string) string {
	return "/api/v1/issues/" + url.PathEscape(key) + strings.Join(rest, "")
}

type listIssuesIn struct {
	Project  string `json:"project,omitempty" jsonschema:"project key such as LIB"`
	Status   string `json:"status,omitempty" jsonschema:"backlog, todo, in_progress, in_review, done or canceled"`
	Assignee string `json:"assignee,omitempty" jsonschema:"assignee name, a bot such as claude-opus or the person"`
	Parent   string `json:"parent,omitempty" jsonschema:"parent issue key, to list its sub-issues"`
}

type keyIn struct {
	Key string `json:"key" jsonschema:"issue key such as LIB-22"`
}

type empty struct{}

func readOnly() *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: new(false)}
}

func (t tools) addRead(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{Name: "list_issues", Description: "List issues. Every filter is optional.", Annotations: readOnly()},
		func(ctx context.Context, req *mcp.CallToolRequest, in listIssuesIn) (*mcp.CallToolResult, any, error) {
			q := url.Values{}
			for k, v := range map[string]string{"project": in.Project, "status": in.Status, "assignee": in.Assignee, "parent": in.Parent} {
				if v != "" {
					q.Set(k, v)
				}
			}
			path := "/api/v1/issues"
			if len(q) > 0 {
				path += "?" + q.Encode()
			}
			return raw(t.call(ctx, req, http.MethodGet, path, nil))
		})
	mcp.AddTool(s, &mcp.Tool{Name: "get_issue", Description: "Get an issue with its comments, sub-issues and relations.", Annotations: readOnly()},
		func(ctx context.Context, req *mcp.CallToolRequest, in keyIn) (*mcp.CallToolResult, any, error) {
			return raw(t.call(ctx, req, http.MethodGet, issuePath(in.Key), nil))
		})
	mcp.AddTool(s, &mcp.Tool{Name: "list_projects", Description: "List projects and their keys.", Annotations: readOnly()},
		func(ctx context.Context, req *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, any, error) {
			snap, err := t.bootstrap(ctx, req)
			if err != nil {
				return nil, nil, err
			}
			out := []map[string]any{}
			for _, p := range live(snap.Projects) {
				out = append(out, pick(p, "key", "name", "default_branch", "finish", "merge_via", "github_repo", "archived_at"))
			}
			return text(out)
		})
	mcp.AddTool(s, &mcp.Tool{Name: "list_bots", Description: "List bots that issues can be assigned to. A bot whose model or effort is empty takes them from save_issue.", Annotations: readOnly()},
		func(ctx context.Context, req *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, any, error) {
			snap, err := t.bootstrap(ctx, req)
			if err != nil {
				return nil, nil, err
			}
			names := map[any]any{}
			for _, a := range live(snap.Actors) {
				names[a["id"]] = a["name"]
			}
			out := []map[string]any{}
			for _, b := range live(snap.Bots) {
				name, ok := names[b["actor_id"]]
				if !ok {
					continue
				}
				row := pick(b, "ade", "model", "effort", "role", "scope", "enabled")
				row["name"] = name
				out = append(out, row)
			}
			return text(out)
		})
	mcp.AddTool(s, &mcp.Tool{Name: "list_inbox", Description: "List the inbox: open review requests, questions and failures waiting for the person.", Annotations: readOnly()},
		func(ctx context.Context, req *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, any, error) {
			snap, err := t.bootstrap(ctx, req)
			if err != nil {
				return nil, nil, err
			}
			keys := map[any]string{}
			for _, p := range live(snap.Projects) {
				keys[p["id"]], _ = p["key"].(string)
			}
			issues := map[any]map[string]any{}
			for _, i := range live(snap.Issues) {
				issues[i["id"]] = i
			}
			out := []map[string]any{}
			for _, n := range live(snap.Notices) {
				if n["resolved_at"] != nil {
					continue
				}
				row := pick(n, "type", "body", "in_terminal", "created_at")
				if issue, ok := issues[n["issue_id"]]; ok {
					row["title"] = issue["title"]
					if num, ok := issue["number"].(float64); ok && keys[issue["project_id"]] != "" {
						row["issue"] = fmt.Sprintf("%s-%d", keys[issue["project_id"]], int64(num))
					}
				}
				out = append(out, row)
			}
			return text(out)
		})
}

type saveIssueIn struct {
	Key         string   `json:"key,omitempty" jsonschema:"issue key to update; leave out to create an issue"`
	Project     *string  `json:"project,omitempty" jsonschema:"project key; required to create"`
	Title       *string  `json:"title,omitempty" jsonschema:"short title as written on a ticket; required to create"`
	Description *string  `json:"description,omitempty" jsonschema:"Markdown. For a bot this is its work order"`
	Status      *string  `json:"status,omitempty" jsonschema:"backlog, todo, in_progress, in_review, done or canceled"`
	Priority    *int     `json:"priority,omitempty" jsonschema:"0 none, 1 urgent, 2 high, 3 medium, 4 low"`
	Assignee    *string  `json:"assignee,omitempty" jsonschema:"assignee name; empty string to unassign. A bot with status todo starts a run"`
	Model       *string  `json:"model,omitempty" jsonschema:"model for a bot whose model is empty"`
	Effort      *string  `json:"effort,omitempty" jsonschema:"effort for a bot whose effort is empty"`
	Parent      *string  `json:"parent,omitempty" jsonschema:"parent issue key; empty string to detach"`
	BlockedBy   []string `json:"blocked_by,omitempty" jsonschema:"keys of issues that must be done first"`
}

type commentIn struct {
	Key  string `json:"key" jsonschema:"issue key such as LIB-22"`
	Body string `json:"body" jsonschema:"comment in Markdown"`
}

type feedbackIn struct {
	Key      string `json:"key" jsonschema:"issue key such as LIB-22"`
	Feedback string `json:"feedback" jsonschema:"what to change"`
}

type answerIn struct {
	Key    string `json:"key" jsonschema:"issue key such as LIB-22"`
	Answer string `json:"answer" jsonschema:"answer to the bot's question"`
}

func (t tools) addWrite(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{Name: "save_issue", Description: "Create an issue (no key; project and title required) or update one (key). Send only the fields that change.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(false), OpenWorldHint: new(false)}},
		func(ctx context.Context, req *mcp.CallToolRequest, in saveIssueIn) (*mcp.CallToolResult, any, error) {
			body := map[string]any{}
			set := func(field string, v *string, clearable bool) {
				if v == nil {
					return
				}
				if clearable && *v == "" {
					body[field] = nil
					return
				}
				body[field] = *v
			}
			set("project_id", in.Project, false)
			set("title", in.Title, false)
			set("description", in.Description, false)
			set("status", in.Status, false)
			set("assignee_id", in.Assignee, true)
			set("assign_model", in.Model, true)
			set("assign_effort", in.Effort, true)
			set("parent_id", in.Parent, true)
			if in.Priority != nil {
				body["priority"] = *in.Priority
			}
			if in.BlockedBy != nil {
				body["blocked_by"] = in.BlockedBy
			}
			if in.Key == "" {
				if in.Project == nil || in.Title == nil {
					return nil, nil, errors.New("project and title are required to create an issue")
				}
				return raw(t.call(ctx, req, http.MethodPost, "/api/v1/issues", body))
			}
			return raw(t.call(ctx, req, http.MethodPatch, issuePath(in.Key), body))
		})
	mcp.AddTool(s, &mcp.Tool{Name: "create_comment", Description: "Comment on an issue.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(false), OpenWorldHint: new(false)}},
		func(ctx context.Context, req *mcp.CallToolRequest, in commentIn) (*mcp.CallToolResult, any, error) {
			return raw(t.call(ctx, req, http.MethodPost, issuePath(in.Key, "/comments"), map[string]string{"body": in.Body}))
		})
	mcp.AddTool(s, &mcp.Tool{Name: "approve_issue", Description: "Approve an issue in review. The bot's branch is merged. Only when the person asks.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(true), OpenWorldHint: new(false)}},
		func(ctx context.Context, req *mcp.CallToolRequest, in keyIn) (*mcp.CallToolResult, any, error) {
			return raw(t.call(ctx, req, http.MethodPost, issuePath(in.Key, "/approve"), nil))
		})
	mcp.AddTool(s, &mcp.Tool{Name: "request_rework", Description: "Send an issue in review back to its bot with feedback. The bot works again on the same branch.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(false), OpenWorldHint: new(false)}},
		func(ctx context.Context, req *mcp.CallToolRequest, in feedbackIn) (*mcp.CallToolResult, any, error) {
			return raw(t.call(ctx, req, http.MethodPost, issuePath(in.Key, "/rework"), map[string]string{"body": in.Feedback}))
		})
	mcp.AddTool(s, &mcp.Tool{Name: "answer_question", Description: "Answer the question the bot asked on an issue. The answer goes to its terminal.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(false), OpenWorldHint: new(false)}},
		func(ctx context.Context, req *mcp.CallToolRequest, in answerIn) (*mcp.CallToolResult, any, error) {
			return raw(t.call(ctx, req, http.MethodPost, issuePath(in.Key, "/answer"), map[string]string{"body": in.Answer}))
		})
}

type snapshot struct {
	Projects []map[string]any `json:"projects"`
	Actors   []map[string]any `json:"actors"`
	Bots     []map[string]any `json:"bots"`
	Issues   []map[string]any `json:"issues"`
	Notices  []map[string]any `json:"notices"`
}

func (t tools) bootstrap(ctx context.Context, req *mcp.CallToolRequest) (snapshot, error) {
	data, err := t.call(ctx, req, http.MethodGet, "/api/sync/bootstrap", nil)
	if err != nil {
		return snapshot{}, err
	}
	var s struct {
		Rows snapshot `json:"rows"`
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return snapshot{}, fmt.Errorf("read bootstrap: %w", err)
	}
	return s.Rows, nil
}

func live(rows []map[string]any) []map[string]any {
	out := rows[:0:0]
	for _, r := range rows {
		if r["deleted_at"] == nil {
			out = append(out, r)
		}
	}
	return out
}

func pick(row map[string]any, keys ...string) map[string]any {
	out := make(map[string]any, len(keys))
	for _, k := range keys {
		out[k] = row[k]
	}
	return out
}
