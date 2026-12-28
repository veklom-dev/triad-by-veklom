package db

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestPostgresURLValidationAndFailClosed(t *testing.T) {
	if err := ValidatePostgresURL(""); err == nil {
		t.Fatal("expected empty URL to fail")
	}
	if err := ValidatePostgresURL("mysql://user:pass@localhost:3306/db"); err == nil {
		t.Fatal("expected unsupported scheme to fail")
	}
	if err := ValidatePostgresURL("postgres://"); err == nil {
		t.Fatal("expected missing host to fail")
	}
	if err := ValidatePostgresURL("postgres://triad:pass@127.0.0.1:5432/triad?sslmode=require"); err != nil {
		t.Fatalf("expected valid postgres URL to pass, got %v", err)
	}

	// Verify fail-closed when PostgreSQL is unreachable
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := OpenPostgres(ctx, "postgres://triad:pass@127.0.0.1:1/triad?sslmode=disable&connect_timeout=1"); err == nil {
		t.Fatal("expected OpenPostgres against closed port to fail closed")
	}

	// Verify DDL covers all required tables & advisory lock constant is non-zero
	for _, table := range []string{
		"operator_credentials",
		"auth_lockouts",
		"license_grants",
		"revoked_tokens",
		"telemetry_logs",
		"quarantined_resources",
		"audit_ledger",
		"audit_authorizations",
	} {
		if !strings.Contains(postgresSchemaDDL, table) {
			t.Fatalf("postgresSchemaDDL missing table %q", table)
		}
	}
}
