package mcp

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (s *Server) SetWebDir(dir string) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		s.webDir = ""
		return
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		s.webDir = trimmed
		return
	}
	s.webDir = abs
}

func (s *Server) resolvePublicOrigin(r *http.Request) string {
	if envOrigin := strings.TrimSpace(os.Getenv("APP_URL")); envOrigin != "" {
		return strings.TrimRight(envOrigin, "/")
	}
	host, proto := s.resolveTrustedHostAndProto(r)
	return fmt.Sprintf("%s://%s", proto, host)
}

func enforceReadOnlyBillboard(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"error": "Method not allowed. M2M discovery billboards are strictly read-only.",
		})
		return false
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("X-Robots-Tag", "all")
	w.Header().Set("X-Triad-Surface", "one-way-billboard")
	return true
}

func (s *Server) registerDiscoveryAndStaticRoutes() {
	s.mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		if !enforceReadOnlyBillboard(w, r) {
			return
		}
		origin := s.resolvePublicOrigin(r)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprintf(w, "User-agent: *\nAllow: /\nAllow: /llms.txt\nAllow: /.well-known/\nAllow: /api/spec\nAllow: /api/health\nDisallow: /api/auth/\nDisallow: /api/audit/\nDisallow: /api/logs/lock/\n\nSitemap: %s/sitemap.xml\n", origin)
	})

	s.mux.HandleFunc("/sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		if !enforceReadOnlyBillboard(w, r) {
			return
		}
		origin := s.resolvePublicOrigin(r)
		today := time.Now().UTC().Format("2006-01-02")
		paths := []string{"/", "/?face=swarm", "/?face=fintech", "/?face=spatial", "/?face=audit", "/?face=ingest", "/llms.txt", "/.well-known/mcp.json", "/.well-known/agent.json"}
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		var b strings.Builder
		b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n")
		for _, p := range paths {
			fmt.Fprintf(&b, "  <url><loc>%s%s</loc><lastmod>%s</lastmod></url>\n", origin, p, today)
		}
		b.WriteString("</urlset>\n")
		_, _ = w.Write([]byte(b.String()))
	})

	s.mux.HandleFunc("/llms.txt", func(w http.ResponseWriter, r *http.Request) {
		if !enforceReadOnlyBillboard(w, r) {
			return
		}
		origin := s.resolvePublicOrigin(r)
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = fmt.Fprintf(w, "# Triad by Veklom\n\n> Unified Go/Rust deterministic spatial telemetry, sharded SET NX PX lock concurrency, Sparse-Dirty BLAKE3 Merkle DAG, and SEKED 1-of-9 governance kernel.\n\n## Machine Discovery\n- MCP Manifest: %s/.well-known/mcp.json\n- Agent Card: %s/.well-known/agent.json\n- Open API & CLI Spec: %s/api/spec\n- SSE Stream: %s/api/stream\n- WebSocket Telemetry Ingest: %s/api/ws/telemetry\n", origin, origin, origin, origin, origin)
	})

	s.mux.HandleFunc("/.well-known/mcp.json", func(w http.ResponseWriter, r *http.Request) {
		if !enforceReadOnlyBillboard(w, r) {
			return
		}
		origin := s.resolvePublicOrigin(r)
		writeJSON(w, http.StatusOK, map[string]any{
			"schemaVersion": "2024-11-05",
			"server": map[string]any{
				"name":           "triadd-mcp-server",
				"vendor":         "Veklom",
				"endpoint":       origin + "/api/mcp",
				"transport":      "http-jsonrpc-2.0",
				"streamEndpoint": origin + "/api/stream",
				"wsTelemetry":    origin + "/api/ws/telemetry",
			},
			"tools": []map[string]any{
				{"name": "triad_read_telemetry", "executionBehavior": "NON_BLOCKING", "requiresOperatorAuth": false},
				{"name": "triad_get_dag_root", "executionBehavior": "NON_BLOCKING", "requiresOperatorAuth": false},
				{"name": "triad_eval_seked", "executionBehavior": "NON_BLOCKING", "requiresOperatorAuth": false},
				{"name": "triad_verify_seked_100k", "executionBehavior": "NON_BLOCKING", "requiresOperatorAuth": false},
				{"name": "triad_acquire_lock", "executionBehavior": "BLOCKING", "requiresOperatorAuth": true},
				{"name": "triad_release_lock", "executionBehavior": "BLOCKING", "requiresOperatorAuth": true},
				{"name": "triad_audit_transaction", "executionBehavior": "BLOCKING", "requiresOperatorAuth": true},
				{"name": "triad_step_telemetry", "executionBehavior": "BLOCKING", "requiresOperatorAuth": true},
			},
		})
	})

	s.mux.HandleFunc("/.well-known/agent.json", func(w http.ResponseWriter, r *http.Request) {
		if !enforceReadOnlyBillboard(w, r) {
			return
		}
		origin := s.resolvePublicOrigin(r)
		writeJSON(w, http.StatusOK, map[string]any{
			"schema_version": "v1",
			"name":           "Triad by Veklom",
			"url":            origin,
			"capabilities": map[string]any{
				"streaming":                true,
				"sseEndpoint":              origin + "/api/stream",
				"wsTelemetryEndpoint":      origin + "/api/ws/telemetry",
				"mcpJsonRpc":               origin + "/api/mcp",
				"sekedDeterministicKernel": true,
				"ismComplianceProfile":     "ACSC ISM December 2026 (SECRET / TOP SECRET)",
			},
		})
	})

	s.mux.HandleFunc("/.well-known/security.txt", func(w http.ResponseWriter, r *http.Request) {
		if !enforceReadOnlyBillboard(w, r) {
			return
		}
		origin := s.resolvePublicOrigin(r)
		expires := time.Now().UTC().Add(180 * 24 * time.Hour).Format(time.RFC3339)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprintf(w, "Canonical: %s/.well-known/security.txt\nPolicy: %s/.well-known/agent.json\nPreferred-Languages: en\nExpires: %s\n", origin, origin, expires)
	})

	// Static Web Console & SPA fallback for all non-/api paths when webDir is configured.
	s.mux.HandleFunc("/", s.handleStaticOrSPA)
}

func (s *Server) handleStaticOrSPA(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/api" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "API route not found"})
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if s.webDir == "" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Web Console static directory not configured (--web-dir)"})
		return
	}

	cleaned := filepath.Clean(strings.TrimPrefix(r.URL.Path, "/"))
	if cleaned == "." || cleaned == string(filepath.Separator) {
		cleaned = "index.html"
	}
	candidate := filepath.Join(s.webDir, cleaned)
	rel, err := filepath.Rel(s.webDir, candidate)
	if err != nil || strings.HasPrefix(rel, "..") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "Invalid path"})
		return
	}

	if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
		if strings.HasPrefix(r.URL.Path, "/assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		http.ServeFile(w, r, candidate)
		return
	}

	indexFile := filepath.Join(s.webDir, "index.html")
	if info, err := os.Stat(indexFile); err == nil && !info.IsDir() {
		http.ServeFile(w, r, indexFile)
		return
	}
	writeJSON(w, http.StatusNotFound, map[string]any{"error": "Web Console index.html not found"})
}
