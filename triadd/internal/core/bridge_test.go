package core

import (
	"context"
	"errors"
	"testing"
)

func TestNewBridgeFailsClosedOnMissingBinary(t *testing.T) {
	if _, err := NewBridge(""); !errors.Is(err, ErrCoreUnavailable) {
		t.Fatalf("expected ErrCoreUnavailable for empty path, got %v", err)
	}
	if _, err := NewBridge("/nonexistent/path/to/triad-core-mcp"); !errors.Is(err, ErrCoreUnavailable) {
		t.Fatalf("expected ErrCoreUnavailable for missing binary, got %v", err)
	}

	var nilBridge *Bridge
	if _, err := nilBridge.Health(context.Background()); !errors.Is(err, ErrCoreUnavailable) {
		t.Fatalf("expected ErrCoreUnavailable on nil bridge, got %v", err)
	}
}
