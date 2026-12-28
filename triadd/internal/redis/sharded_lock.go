package redis

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"regexp"
	"strings"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

var (
	ErrRedisUnavailable = errors.New("redis lock backend unavailable (fail-closed)")
	ErrInvalidLockInput = errors.New("invalid lock parameter")
	ErrLockNotOwned     = errors.New("lock does not exist or ownership token mismatch")

	reLockPrefix = regexp.MustCompile(`^lock:`)
	reShardTail  = regexp.MustCompile(`:b\d+$`)
)

// Exact Lua scripts matching redis-lock-module/scripts/*.lua
const acquireLua = `
local key = KEYS[1]
local owner = ARGV[1]
local ttl = tonumber(ARGV[2])

local current_owner = redis.call('GET', key)

if not current_owner then
    redis.call('SET', key, owner, 'PX', ttl)
    return 1
elseif current_owner == owner then
    redis.call('PEXPIRE', key, ttl)
    return 1
else
    return 0
end
`

const renewLua = `
local key = KEYS[1]
local owner = ARGV[1]
local ttl = tonumber(ARGV[2])

local current_owner = redis.call('GET', key)

if current_owner == owner then
    redis.call('PEXPIRE', key, ttl)
    return 1
else
    return 0
end
`

const releaseLua = `
local key = KEYS[1]
local owner = ARGV[1]

local current_owner = redis.call('GET', key)

if current_owner == owner then
    return redis.call('DEL', key)
else
    return 0
end
`

const statusLua = `
local key = KEYS[1]
local owner = redis.call('GET', key)

if owner then
    local ttl = redis.call('PTTL', key)
    return { owner, ttl }
else
    return { false, -2 }
end
`

type ActiveLock struct {
	Key         string  `json:"key"`
	ResourceID  string  `json:"resourceId"`
	ShardID     string  `json:"shardId"`
	Strategy    string  `json:"strategy"`
	ClientID    string  `json:"clientId"`
	AcquiredAt  int64   `json:"acquiredAt"`
	ExpiresAt   int64   `json:"expiresAt"`
	DurationMax int64   `json:"durationMax"`
	LatencyMs   float64 `json:"latencyMs"`
}

type AcquireRequest struct {
	ResourceID    string
	Strategy      string
	ShardCount    int
	ExplicitShard *int
	ShardAlgo     string
	TTLMs         int64
	Actor         string
	OwnerToken    string
}

type AcquireResult struct {
	Acquired   bool        `json:"acquired"`
	Key        string      `json:"key"`
	ResourceID string      `json:"resourceId"`
	ShardID    string      `json:"shardId"`
	Strategy   string      `json:"strategy"`
	ClientID   string      `json:"clientId"`
	LatencyMs  float64     `json:"latencyMs"`
	TTLMs      int64       `json:"ttlMs"`
	HeldBy     string      `json:"heldBy,omitempty"`
	Lock       *ActiveLock `json:"lock,omitempty"`
}

type LockStatusResult struct {
	Key            string      `json:"key"`
	Held           bool        `json:"held"`
	Owner          string      `json:"owner,omitempty"`
	TTLMsRemaining int64       `json:"ttlMsRemaining"`
	Lock           *ActiveLock `json:"lock,omitempty"`
	LatencyMs      float64     `json:"latencyMs"`
}

type ShardedLockManager struct {
	client     *goredis.Client
	acquireScr *goredis.Script
	renewScr   *goredis.Script
	releaseScr *goredis.Script
	statusScr  *goredis.Script
}

func NewShardedLockManager(redisURL string) (*ShardedLockManager, error) {
	trimmed := strings.TrimSpace(redisURL)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: REDIS_URL is not configured", ErrRedisUnavailable)
	}
	opts, err := goredis.ParseURL(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid REDIS_URL: %v", ErrRedisUnavailable, err)
	}
	if opts.DialTimeout == 0 {
		opts.DialTimeout = 2 * time.Second
	}
	if opts.ReadTimeout == 0 {
		opts.ReadTimeout = 2 * time.Second
	}
	if opts.WriteTimeout == 0 {
		opts.WriteTimeout = 2 * time.Second
	}

	client := goredis.NewClient(opts)
	return &ShardedLockManager{
		client:     client,
		acquireScr: goredis.NewScript(acquireLua),
		renewScr:   goredis.NewScript(renewLua),
		releaseScr: goredis.NewScript(releaseLua),
		statusScr:  goredis.NewScript(statusLua),
	}, nil
}

func (m *ShardedLockManager) Ping(ctx context.Context) error {
	if m == nil || m.client == nil {
		return ErrRedisUnavailable
	}
	if err := m.client.Ping(ctx).Err(); err != nil {
		return fmt.Errorf("%w: %v", ErrRedisUnavailable, err)
	}
	return nil
}

func (m *ShardedLockManager) Close() error {
	if m == nil || m.client == nil {
		return nil
	}
	return m.client.Close()
}

func NormalizeResourceID(raw string) string {
	s := strings.TrimSpace(raw)
	s = reLockPrefix.ReplaceAllString(s, "")
	s = reShardTail.ReplaceAllString(s, "")
	return s
}

// DeterministicShardID computes shard index strictly deterministically via FNV-1a (default) or SHA-256.
func DeterministicShardID(resourceID string, shardCount int, algo string) int {
	if shardCount <= 1 {
		return 0
	}
	norm := NormalizeResourceID(resourceID)
	if strings.EqualFold(algo, "sha256") {
		sum := sha256.Sum256([]byte(norm))
		v := binary.BigEndian.Uint32(sum[:4])
		return int(v % uint32(shardCount))
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(norm))
	return int(h.Sum32() % uint32(shardCount))
}

func BuildLockKey(resourceID string, shardIdx int) (lockKey string, metaKey string, shardLabel string) {
	norm := NormalizeResourceID(resourceID)
	shardLabel = fmt.Sprintf("b%d", shardIdx)
	lockKey = fmt.Sprintf("lock:%s:%s", norm, shardLabel)
	metaKey = fmt.Sprintf("lockmeta:%s:%s", norm, shardLabel)
	return lockKey, metaKey, shardLabel
}

func MetaKeyFromLockKey(lockKey string) string {
	if strings.HasPrefix(lockKey, "lock:") {
		return "lockmeta:" + strings.TrimPrefix(lockKey, "lock:")
	}
	return "lockmeta:" + lockKey
}

func GenerateOwnershipToken(actor string) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("csprng failure generating lock token: %w", err)
	}
	cleanActor := strings.TrimSpace(actor)
	if cleanActor == "" {
		cleanActor = "worker"
	}
	cleanActor = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, cleanActor)
	return fmt.Sprintf("client:%s:%s", cleanActor, hex.EncodeToString(raw[:])), nil
}

func (m *ShardedLockManager) Acquire(ctx context.Context, req AcquireRequest) (*AcquireResult, error) {
	if m == nil || m.client == nil {
		return nil, ErrRedisUnavailable
	}
	resourceID := NormalizeResourceID(req.ResourceID)
	if resourceID == "" {
		return nil, fmt.Errorf("%w: resourceId cannot be empty", ErrInvalidLockInput)
	}
	shardCount := req.ShardCount
	if shardCount <= 0 {
		shardCount = 4
	}
	shardIdx := DeterministicShardID(resourceID, shardCount, req.ShardAlgo)
	if req.ExplicitShard != nil {
		if *req.ExplicitShard < 0 || *req.ExplicitShard >= shardCount {
			return nil, fmt.Errorf("%w: shardId %d out of bounds [0..%d)", ErrInvalidLockInput, *req.ExplicitShard, shardCount)
		}
		shardIdx = *req.ExplicitShard
	}

	ttlMs := req.TTLMs
	if ttlMs <= 0 {
		ttlMs = 12000
	}
	if ttlMs < 50 || ttlMs > 600000 {
		return nil, fmt.Errorf("%w: ttlMs must be within 50..600000", ErrInvalidLockInput)
	}

	strategy := strings.ToUpper(strings.TrimSpace(req.Strategy))
	if strategy == "" {
		strategy = "SHARDED_TRIAD"
	}
	switch strategy {
	case "SHARDED_TRIAD", "SET_NX_PX", "EVALSHA":
	default:
		return nil, fmt.Errorf("%w: unsupported strategy %q", ErrInvalidLockInput, strategy)
	}

	token := strings.TrimSpace(req.OwnerToken)
	if token == "" {
		var err error
		token, err = GenerateOwnershipToken(req.Actor)
		if err != nil {
			return nil, err
		}
	}

	lockKey, metaKey, shardLabel := BuildLockKey(resourceID, shardIdx)
	ttl := time.Duration(ttlMs) * time.Millisecond

	start := time.Now()
	var acquired bool
	if strategy == "EVALSHA" {
		res, err := m.acquireScr.Run(ctx, m.client, []string{lockKey}, token, ttlMs).Int64()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRedisUnavailable, err)
		}
		acquired = res == 1
	} else {
		statusCmd := m.client.SetArgs(ctx, lockKey, token, goredis.SetArgs{
			Mode: "NX",
			TTL:  ttl,
		})
		val, err := statusCmd.Result()
		if err != nil && !errors.Is(err, goredis.Nil) {
			return nil, fmt.Errorf("%w: %v", ErrRedisUnavailable, err)
		}
		acquired = err == nil && strings.EqualFold(val, "OK")
	}

	elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
	latencyMs := float64(int64(elapsedMs*100+0.5)) / 100.0

	var lockObj *ActiveLock
	var heldBy string
	if acquired {
		nowMs := time.Now().UnixMilli()
		lockObj = &ActiveLock{
			Key:         lockKey,
			ResourceID:  resourceID,
			ShardID:     shardLabel,
			Strategy:    strategy,
			ClientID:    token,
			AcquiredAt:  nowMs,
			ExpiresAt:   nowMs + ttlMs,
			DurationMax: ttlMs,
			LatencyMs:   latencyMs,
		}
		metaBytes, err := json.Marshal(lockObj)
		if err == nil {
			_ = m.client.Set(ctx, metaKey, string(metaBytes), ttl).Err()
		}
	} else if curOwner, err := m.client.Get(ctx, lockKey).Result(); err == nil {
		heldBy = curOwner
	}

	return &AcquireResult{
		Acquired:   acquired,
		Key:        lockKey,
		ResourceID: resourceID,
		ShardID:    shardLabel,
		Strategy:   strategy,
		ClientID:   token,
		LatencyMs:  latencyMs,
		TTLMs:      ttlMs,
		HeldBy:     heldBy,
		Lock:       lockObj,
	}, nil
}

func (m *ShardedLockManager) Renew(ctx context.Context, lockKey string, ownerToken string, ttlMs int64) (bool, float64, error) {
	if m == nil || m.client == nil {
		return false, 0, ErrRedisUnavailable
	}
	if strings.TrimSpace(lockKey) == "" || strings.TrimSpace(ownerToken) == "" {
		return false, 0, fmt.Errorf("%w: lockKey and ownerToken are required", ErrInvalidLockInput)
	}
	if ttlMs < 50 || ttlMs > 600000 {
		return false, 0, fmt.Errorf("%w: ttlMs must be within 50..600000", ErrInvalidLockInput)
	}

	start := time.Now()
	res, err := m.renewScr.Run(ctx, m.client, []string{lockKey}, ownerToken, ttlMs).Int64()
	if err != nil {
		return false, 0, fmt.Errorf("%w: %v", ErrRedisUnavailable, err)
	}
	latencyMs := float64(int64((float64(time.Since(start).Microseconds())/1000.0)*100+0.5)) / 100.0

	if res != 1 {
		return false, latencyMs, nil
	}

	metaKey := MetaKeyFromLockKey(lockKey)
	ttl := time.Duration(ttlMs) * time.Millisecond
	if rawMeta, err := m.client.Get(ctx, metaKey).Result(); err == nil {
		var meta ActiveLock
		if json.Unmarshal([]byte(rawMeta), &meta) == nil {
			meta.ExpiresAt = time.Now().UnixMilli() + ttlMs
			meta.DurationMax = ttlMs
			if updated, err := json.Marshal(meta); err == nil {
				_ = m.client.Set(ctx, metaKey, string(updated), ttl).Err()
			}
		}
	}

	return true, latencyMs, nil
}

func (m *ShardedLockManager) Release(ctx context.Context, lockKey string, ownerToken string, forceAdmin bool) (bool, float64, error) {
	if m == nil || m.client == nil {
		return false, 0, ErrRedisUnavailable
	}
	if strings.TrimSpace(lockKey) == "" {
		return false, 0, fmt.Errorf("%w: lockKey is required", ErrInvalidLockInput)
	}
	metaKey := MetaKeyFromLockKey(lockKey)
	start := time.Now()

	var released bool
	if forceAdmin && strings.TrimSpace(ownerToken) == "" {
		deleted, err := m.client.Del(ctx, lockKey, metaKey).Result()
		if err != nil {
			return false, 0, fmt.Errorf("%w: %v", ErrRedisUnavailable, err)
		}
		released = deleted > 0
	} else {
		if strings.TrimSpace(ownerToken) == "" {
			return false, 0, fmt.Errorf("%w: ownerToken is required when forceAdmin is false", ErrInvalidLockInput)
		}
		res, err := m.releaseScr.Run(ctx, m.client, []string{lockKey}, ownerToken).Int64()
		if err != nil {
			return false, 0, fmt.Errorf("%w: %v", ErrRedisUnavailable, err)
		}
		released = res == 1
		if released {
			_ = m.client.Del(ctx, metaKey).Err()
		}
	}

	latencyMs := float64(int64((float64(time.Since(start).Microseconds())/1000.0)*100+0.5)) / 100.0
	return released, latencyMs, nil
}

func (m *ShardedLockManager) Status(ctx context.Context, lockKey string) (*LockStatusResult, error) {
	if m == nil || m.client == nil {
		return nil, ErrRedisUnavailable
	}
	if strings.TrimSpace(lockKey) == "" {
		return nil, fmt.Errorf("%w: lockKey is required", ErrInvalidLockInput)
	}

	start := time.Now()
	vals, err := m.statusScr.Run(ctx, m.client, []string{lockKey}).Slice()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRedisUnavailable, err)
	}
	latencyMs := float64(int64((float64(time.Since(start).Microseconds())/1000.0)*100+0.5)) / 100.0

	res := &LockStatusResult{
		Key:            lockKey,
		Held:           false,
		TTLMsRemaining: -2,
		LatencyMs:      latencyMs,
	}
	if len(vals) >= 2 {
		if ownerStr, ok := vals[0].(string); ok && ownerStr != "" {
			res.Held = true
			res.Owner = ownerStr
		}
		if ttlVal, ok := vals[1].(int64); ok {
			res.TTLMsRemaining = ttlVal
		}
	}

	if res.Held {
		metaKey := MetaKeyFromLockKey(lockKey)
		if rawMeta, err := m.client.Get(ctx, metaKey).Result(); err == nil {
			var meta ActiveLock
			if json.Unmarshal([]byte(rawMeta), &meta) == nil {
				res.Lock = &meta
			}
		}
	}

	return res, nil
}

func (m *ShardedLockManager) ListActiveLocks(ctx context.Context) (map[string]ActiveLock, error) {
	if m == nil || m.client == nil {
		return nil, ErrRedisUnavailable
	}

	out := make(map[string]ActiveLock)
	var cursor uint64
	var keys []string

	for {
		batch, nextCursor, err := m.client.Scan(ctx, cursor, "lock:*", 100).Result()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRedisUnavailable, err)
		}
		keys = append(keys, batch...)
		cursor = nextCursor
		if cursor == 0 {
			break
		}
	}

	if len(keys) == 0 {
		return out, nil
	}

	pipe := m.client.Pipeline()
	valCmds := make([]*goredis.StringCmd, len(keys))
	ttlCmds := make([]*goredis.DurationCmd, len(keys))
	metaCmds := make([]*goredis.StringCmd, len(keys))
	for i, k := range keys {
		valCmds[i] = pipe.Get(ctx, k)
		ttlCmds[i] = pipe.PTTL(ctx, k)
		metaCmds[i] = pipe.Get(ctx, MetaKeyFromLockKey(k))
	}
	_, err := pipe.Exec(ctx)
	if err != nil && !errors.Is(err, goredis.Nil) {
		return nil, fmt.Errorf("%w: %v", ErrRedisUnavailable, err)
	}

	nowMs := time.Now().UnixMilli()
	for i, k := range keys {
		owner, err := valCmds[i].Result()
		if err != nil || owner == "" {
			continue
		}
		ttlDur, _ := ttlCmds[i].Result()
		ttlMs := ttlDur.Milliseconds()
		if ttlMs == -2 {
			continue
		}

		if rawMeta, err := metaCmds[i].Result(); err == nil && rawMeta != "" {
			var meta ActiveLock
			if json.Unmarshal([]byte(rawMeta), &meta) == nil {
				if ttlMs > 0 {
					meta.ExpiresAt = nowMs + ttlMs
				}
				out[k] = meta
				continue
			}
		}

		// Reconstruct minimal ActiveLock if lockmeta:* expired or missing
		shardLabel := "b0"
		if idx := strings.LastIndex(k, ":b"); idx != -1 {
			shardLabel = k[idx+1:]
		}
		durationMax := ttlMs
		if durationMax < 0 {
			durationMax = 0
		}
		out[k] = ActiveLock{
			Key:         k,
			ResourceID:  NormalizeResourceID(k),
			ShardID:     shardLabel,
			Strategy:    "SHARDED_TRIAD",
			ClientID:    owner,
			AcquiredAt:  nowMs,
			ExpiresAt:   nowMs + durationMax,
			DurationMax: durationMax,
			LatencyMs:   0,
		}
	}

	return out, nil
}
