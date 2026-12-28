package core

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultRequestTimeout = 2000 * time.Millisecond
	maxRestartsInWindow   = 5
	restartWindow         = 60 * time.Second
)

var (
	ErrCoreUnavailable = errors.New("triad-core-mcp engine unavailable (fail-closed)")
	ErrCoreTimeout     = errors.New("triad-core-mcp RPC request timed out")
)

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
	ID      int64  `json:"id"`
}

type rpcError struct {
	Code    int64  `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type toolCallEnvelope struct {
	Data json.RawMessage `json:"data"`
}

type Bridge struct {
	binPath string
	timeout time.Duration

	mu           sync.Mutex
	cmd          *exec.Cmd
	stdin        io.WriteCloser
	linesCh      chan lineRead
	closed       bool
	restartTimes []time.Time
	nextID       atomic.Int64
}

type lineRead struct {
	line []byte
	err  error
}

func NewBridge(binPath string) (*Bridge, error) {
	resolved := strings.TrimSpace(binPath)
	if resolved == "" {
		resolved = strings.TrimSpace(os.Getenv("TRIAD_CORE_BIN"))
	}
	if resolved == "" {
		return nil, fmt.Errorf("%w: TRIAD_CORE_BIN / --core-bin not configured", ErrCoreUnavailable)
	}
	info, err := os.Stat(resolved)
	if err != nil || info.IsDir() {
		return nil, fmt.Errorf("%w: binary not found at %q", ErrCoreUnavailable, resolved)
	}

	b := &Bridge{
		binPath: resolved,
		timeout: DefaultRequestTimeout,
	}
	if err := b.startLocked(); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *Bridge) startLocked() error {
	now := time.Now()
	filtered := b.restartTimes[:0]
	for _, ts := range b.restartTimes {
		if now.Sub(ts) <= restartWindow {
			filtered = append(filtered, ts)
		}
	}
	b.restartTimes = filtered
	if len(b.restartTimes) >= maxRestartsInWindow {
		return fmt.Errorf("%w: bounded restart limit (%d in %s) exceeded", ErrCoreUnavailable, maxRestartsInWindow, restartWindow)
	}

	cmd := exec.Command(b.binPath)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("%w: stdin pipe error: %v", ErrCoreUnavailable, err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return fmt.Errorf("%w: stdout pipe error: %v", ErrCoreUnavailable, err)
	}
	cmd.Stderr = io.Discard

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return fmt.Errorf("%w: failed to spawn %q: %v", ErrCoreUnavailable, b.binPath, err)
	}

	linesCh := make(chan lineRead, 16)
	go func(r io.Reader, ch chan<- lineRead) {
		scanner := bufio.NewScanner(r)
		scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for scanner.Scan() {
			cp := append([]byte(nil), scanner.Bytes()...)
			ch <- lineRead{line: cp}
		}
		err := scanner.Err()
		if err == nil {
			err = io.EOF
		}
		ch <- lineRead{err: err}
		close(ch)
	}(stdout, linesCh)

	b.cmd = cmd
	b.stdin = stdin
	b.linesCh = linesCh
	b.restartTimes = append(b.restartTimes, now)
	return nil
}

func (b *Bridge) stopLocked() {
	if b.stdin != nil {
		_ = b.stdin.Close()
		b.stdin = nil
	}
	if b.cmd != nil && b.cmd.Process != nil {
		_ = b.cmd.Process.Kill()
		_ = b.cmd.Wait()
	}
	b.cmd = nil
	b.linesCh = nil
}

func (b *Bridge) ensureAliveLocked() error {
	if b.closed {
		return fmt.Errorf("%w: bridge closed", ErrCoreUnavailable)
	}
	if b.cmd == nil || b.stdin == nil || b.linesCh == nil {
		return b.startLocked()
	}
	return nil
}

func (b *Bridge) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	b.stopLocked()
	return nil
}

func (b *Bridge) CallRaw(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if b == nil {
		return nil, ErrCoreUnavailable
	}
	reqCtx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()

	b.mu.Lock()
	defer b.mu.Unlock()

	if err := b.ensureAliveLocked(); err != nil {
		return nil, err
	}

	id := b.nextID.Add(1)
	payload, err := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		Method:  method,
		Params:  params,
		ID:      id,
	})
	if err != nil {
		return nil, err
	}
	payload = append(payload, '\n')

	if _, err := b.stdin.Write(payload); err != nil {
		b.stopLocked()
		if rErr := b.startLocked(); rErr != nil {
			return nil, rErr
		}
		if _, err2 := b.stdin.Write(payload); err2 != nil {
			b.stopLocked()
			return nil, fmt.Errorf("%w: write failed: %v", ErrCoreUnavailable, err2)
		}
	}

	select {
	case <-reqCtx.Done():
		b.stopLocked()
		return nil, fmt.Errorf("%w: %v", ErrCoreTimeout, reqCtx.Err())
	case lr, ok := <-b.linesCh:
		if !ok || lr.err != nil {
			b.stopLocked()
			return nil, fmt.Errorf("%w: stream closed (%v)", ErrCoreUnavailable, lr.err)
		}
		var resp rpcResponse
		if err := json.Unmarshal(lr.line, &resp); err != nil {
			return nil, fmt.Errorf("invalid JSON-RPC response from triad-core-mcp: %w", err)
		}
		if resp.Error != nil {
			return nil, fmt.Errorf("triad-core-mcp RPC error (%d): %s", resp.Error.Code, resp.Error.Message)
		}
		return resp.Result, nil
	}
}

func (b *Bridge) CallTool(ctx context.Context, toolName string, arguments any) (json.RawMessage, error) {
	if arguments == nil {
		arguments = map[string]any{}
	}
	res, err := b.CallRaw(ctx, "tools/call", map[string]any{
		"name":      toolName,
		"arguments": arguments,
	})
	if err != nil {
		return nil, err
	}
	var env toolCallEnvelope
	if err := json.Unmarshal(res, &env); err == nil && len(env.Data) > 0 {
		return env.Data, nil
	}
	return res, nil
}

func (b *Bridge) Health(ctx context.Context) (json.RawMessage, error) {
	return b.CallTool(ctx, "triad_health", map[string]any{})
}

func (b *Bridge) StepTelemetry(ctx context.Context, args any) (json.RawMessage, error) {
	return b.CallTool(ctx, "triad_step_telemetry", args)
}

func (b *Bridge) GetDagRoot(ctx context.Context) (json.RawMessage, error) {
	return b.CallTool(ctx, "triad_get_dag_root", map[string]any{})
}

func (b *Bridge) SekedEvaluate(ctx context.Context, args any) (json.RawMessage, error) {
	return b.CallTool(ctx, "triad_seked_evaluate", args)
}

func (b *Bridge) SekedVerify100k(ctx context.Context, profile string) (json.RawMessage, error) {
	return b.CallTool(ctx, "triad_seked_verify_100k", map[string]any{"profile": profile})
}
