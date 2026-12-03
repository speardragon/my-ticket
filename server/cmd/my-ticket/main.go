package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/go-chi/chi/v5"

	"my-ticket/server/internal/api"
	"my-ticket/server/internal/attach"
	"my-ticket/server/internal/auth"
	"my-ticket/server/internal/backup"
	"my-ticket/server/internal/db"
	"my-ticket/server/internal/mcpserver"
	"my-ticket/server/internal/mutate"
	"my-ticket/server/internal/push"
	"my-ticket/server/internal/runner/hub"
	mtsync "my-ticket/server/internal/sync"
	"my-ticket/server/web"
)

func main() {
	openAPI := flag.Bool("openapi", false, "write the OpenAPI schema to stdout")
	flag.Parse()

	if flag.Arg(0) == "backup" {
		if err := runBackup(context.Background()); err != nil {
			log.Fatal(err)
		}
		return
	}
	if err := run(context.Background(), *openAPI); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, openAPI bool) error {
	if openAPI {
		_, schema, _ := newRouter(nil, nil, nil, "")
		api.RegisterPush(schema, nil)
		if err := json.NewEncoder(os.Stdout).Encode(schema.OpenAPI()); err != nil {
			return fmt.Errorf("write OpenAPI schema: %w", err)
		}
		return nil
	}

	dataDir := dataDir()
	conn, err := db.Open(ctx, filepath.Join(dataDir, "my-ticket.db"))
	if err != nil {
		return fmt.Errorf("initialize database: %w", err)
	}
	defer conn.Close()

	authenticator, err := auth.New(conn, os.Getenv("MT_PASSWORD_HASH"), os.Getenv("MT_SESSION_KEY"))
	if err != nil {
		return fmt.Errorf("initialize authentication: %w", err)
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	// One store for every writer, so each commit wakes sync sockets and the runner hub.
	store := mtsync.New(conn)
	if err := mutate.New(store).ResumeQueue(ctx); err != nil {
		return fmt.Errorf("resume run queue: %w", err)
	}
	pusher := push.New(conn, push.ConfigFromEnv(), nil)
	if !pusher.Enabled() {
		log.Print("Web push is off: set MT_VAPID_PUBLIC and MT_VAPID_PRIVATE to turn it on")
	}
	router, schema, runners := newRouter(conn, store, authenticator, filepath.Join(dataDir, "files"))
	api.RegisterPush(schema, pusher)
	go runners.Run(ctx)
	if watcher, err := pusher.Watch(ctx, store); err != nil {
		log.Printf("Web push watcher not started: %v", err)
	} else {
		go watcher.Run(ctx)
	}
	go attach.New(store, conn, filepath.Join(dataDir, "files")).Run(ctx)
	go backup.Daily(ctx, conn, filepath.Join(dataDir, "backups"))
	spa, err := web.Handler()
	if err != nil {
		return err
	}
	router.NotFound(spa.ServeHTTP)

	addr := os.Getenv("MT_ADDR")
	if addr == "" {
		port := os.Getenv("PORT")
		if port == "" {
			port = "8080"
		}
		addr = net.JoinHostPort("", port)
	}
	server := &http.Server{
		Addr:              addr,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	log.Printf("Listening on %s", addr)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve HTTP: %w", err)
	}
	return nil
}

func dataDir() string {
	if dir := os.Getenv("MT_DATA_DIR"); dir != "" {
		return dir
	}
	return "data"
}

// runBackup takes a snapshot now, next to the daily ones, for manual backups before risky changes.
func runBackup(ctx context.Context) error {
	dir := dataDir()
	conn, err := db.Open(ctx, filepath.Join(dir, "my-ticket.db"))
	if err != nil {
		return fmt.Errorf("initialize database: %w", err)
	}
	defer conn.Close()
	path, err := backup.Snapshot(ctx, conn, filepath.Join(dir, "backups"), backup.Keep, time.Now())
	if err != nil {
		return err
	}
	fmt.Println(path)
	return nil
}

func newRouter(conn *sql.DB, store *mtsync.Store, authenticator *auth.Auth, filesDir string) (*chi.Mux, huma.API, *hub.Hub) {
	router := chi.NewRouter()
	hash := func(string) []byte { return nil }
	if authenticator != nil {
		router.Use(authenticator.Middleware)
		router.HandleFunc("/api/login", authenticator.Login)
		router.HandleFunc("/api/logout", authenticator.Logout)
		router.HandleFunc("/api/tokens", authenticator.Tokens)
		router.HandleFunc("/api/tokens/*", authenticator.Tokens)
		hash = authenticator.Hash
		oauth := authenticator.OAuth(os.Getenv("MT_PUBLIC_URL"))
		router.HandleFunc("/.well-known/oauth-authorization-server", oauth.Metadata)
		router.HandleFunc("/.well-known/oauth-protected-resource", oauth.ResourceMetadata)
		router.HandleFunc("/.well-known/oauth-protected-resource/*", oauth.ResourceMetadata)
		router.HandleFunc("/oauth/register", oauth.Register)
		router.HandleFunc("/oauth/authorize", oauth.Authorize)
		router.HandleFunc("/oauth/token", oauth.Token)
		// MCP tools call /api on this same router with the caller's token.
		mcp := mcpserver.New(router, authenticator.TokenActor, oauth.ResourceMetadataURL, "1")
		router.Handle("/mcp", mcp.Full)
		router.Handle("/mcp/readonly", mcp.ReadOnly)
	}
	if store == nil {
		store = mtsync.New(conn)
	}
	schema := api.Register(router)
	api.RegisterSync(router, schema, store)
	api.RegisterV1(schema, store)
	files := attach.New(store, conn, filesDir)
	files.Register(router)
	api.RegisterAgent(schema, store)
	runners := hub.New(conn, store, hash)
	hub.Register(router, schema, runners)
	return router, schema, runners
}
