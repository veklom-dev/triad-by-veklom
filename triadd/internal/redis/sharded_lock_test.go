package redis

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestDeterministicShardingAndKeyFormat(t *testing.T) {
	s1 := DeterministicShardID("inventory_sku_993", 4, "fnv1a")
	s2 := DeterministicShardID("lock:inventory_sku_993:b2", 4, "fnv1a")
	if s1 != s2 {
		t.Fatalf("expected normalized deterministic shard match, got %d vs %d", s1, s2)
	}
	if s1 < 0 || s1 >= 4 {
		t.Fatalf("shard out of range: %d", s1)
	}

	lockKey, metaKey, shardLabel := BuildLockKey("inventory_sku_993", s1)
	if !strings.HasPrefix(lockKey, "lock:inventory_sku_993:b") {
		t.Fatalf("unexpected lock key: %s", lockKey)
	}
	if metaKey != "lockmeta:inventory_sku_993:"+shardLabel {
		t.Fatalf("unexpected meta key: %s", metaKey)
	}
	if MetaKeyFromLockKey(lockKey) != metaKey {
		t.Fatalf("MetaKeyFromLockKey mismatch: %s vs %s", MetaKeyFromLockKey(lockKey), metaKey)
	}

	sha1 := DeterministicShardID("payment_charge:115", 8, "sha256")
	sha2 := DeterministicShardID("payment_charge:115", 8, "sha256")
	if sha1 != sha2 || sha1 < 0 || sha1 >= 8 {
		t.Fatalf("SHA-256 deterministic shard failed: %d vs %d", sha1, sha2)
	}
}

func TestGenerateOwnershipTokenCSPRNG(t *testing.T) {
	seen := make(map[string]struct{}, 64)
	for i := 0; i < 64; i++ {
		tok, err := GenerateOwnershipToken("operator-1")
		if err != nil {
			t.Fatalf("unexpected token error: %v", err)
		}
		if !strings.HasPrefix(tok, "client:operator-1:") {
			t.Fatalf("unexpected token prefix: %s", tok)
		}
		if _, dup := seen[tok]; dup {
			t.Fatalf("duplicate CSPRNG token generated: %s", tok)
		}
		seen[tok] = struct{}{}
	}
}

func TestFailClosedWhenRedisUnconfiguredOrUnavailable(t *testing.T) {
	if _, err := NewShardedLockManager(""); !errors.Is(err, ErrRedisUnavailable) {
		t.Fatalf("expected ErrRedisUnavailable for empty REDIS_URL, got %v", err)
	}

	var nilMgr *ShardedLockManager
	ctx := context.Background()
	if err := nilMgr.Ping(ctx); !errors.Is(err, ErrRedisUnavailable) {
		t.Fatalf("expected ErrRedisUnavailable on nil manager Ping, got %v", err)
	}
	if _, err := nilMgr.Acquire(ctx, AcquireRequest{ResourceID: "sku_1"}); !errors.Is(err, ErrRedisUnavailable) {
		t.Fatalf("expected ErrRedisUnavailable on nil manager Acquire, got %v", err)
	}
	if _, _, err := nilMgr.Renew(ctx, "lock:sku_1:b0", "tok", 1000); !errors.Is(err, ErrRedisUnavailable) {
		t.Fatalf("expected ErrRedisUnavailable on nil manager Renew, got %v", err)
	}
	if _, _, err := nilMgr.Release(ctx, "lock:sku_1:b0", "tok", false); !errors.Is(err, ErrRedisUnavailable) {
		t.Fatalf("expected ErrRedisUnavailable on nil manager Release, got %v", err)
	}
	if _, err := nilMgr.Status(ctx, "lock:sku_1:b0"); !errors.Is(err, ErrRedisUnavailable) {
		t.Fatalf("expected ErrRedisUnavailable on nil manager Status, got %v", err)
	}
	if _, err := nilMgr.ListActiveLocks(ctx); !errors.Is(err, ErrRedisUnavailable) {
		t.Fatalf("expected ErrRedisUnavailable on nil manager ListActiveLocks, got %v", err)
	}
}
