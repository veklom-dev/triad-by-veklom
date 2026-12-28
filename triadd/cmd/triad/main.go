package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/veklom/triadd/internal/seked"
)

type cliArgs struct {
	positional []string
	flags      map[string]string
	boolFlags  map[string]bool
}

func parseArgs(argv []string) cliArgs {
	res := cliArgs{
		flags:     make(map[string]string),
		boolFlags: make(map[string]bool),
	}
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if strings.HasPrefix(arg, "--") {
			trimmed := strings.TrimPrefix(arg, "--")
			if eq := strings.IndexByte(trimmed, '='); eq != -1 {
				res.flags[trimmed[:eq]] = trimmed[eq+1:]
			} else if i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "--") {
				res.flags[trimmed] = argv[i+1]
				i++
			} else {
				res.boolFlags[trimmed] = true
			}
		} else {
			res.positional = append(res.positional, arg)
		}
	}
	return res
}

func (a cliArgs) flag(name, def string) string {
	if v, ok := a.flags[name]; ok && strings.TrimSpace(v) != "" {
		return v
	}
	return def
}

func (a cliArgs) hasFlag(name string) bool {
	if a.boolFlags[name] {
		return true
	}
	_, ok := a.flags[name]
	return ok
}

func generatePasscode() (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	const letters = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	const digits = "23456789"
	buf := make([]byte, 16)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", err
		}
		buf[i] = alphabet[n.Int64()]
	}
	n0, _ := rand.Int(rand.Reader, big.NewInt(int64(len(letters))))
	n1, _ := rand.Int(rand.Reader, big.NewInt(int64(len(digits))))
	buf[0] = letters[n0.Int64()]
	buf[3] = digits[n1.Int64()]
	return fmt.Sprintf("%s-%s-%s-%s", buf[0:4], buf[4:8], buf[8:12], buf[12:16]), nil
}

func resolveEndpoint(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		for _, envKey := range []string{"TRIAD_ENDPOINT", "TRIAD_BASE_URL", "TRIAD_API_URL"} {
			if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
				raw = v
				break
			}
		}
	}
	if strings.TrimSpace(raw) == "" {
		raw = "http://127.0.0.1:7000"
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("unsupported endpoint protocol %q (use http:// or https://)", u.Scheme)
	}
	return u.Scheme + "://" + u.Host, nil
}

func doRequest(endpoint, method, path, token string, body any, extraHeaders map[string]string) (int, []byte, error) {
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, endpoint+path, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	return resp.StatusCode, raw, err
}

func printPrettyJSON(raw []byte) {
	var v any
	if json.Unmarshal(raw, &v) == nil {
		b, _ := json.MarshalIndent(v, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Println(string(raw))
}

func runStream(endpoint, token string, limit int) error {
	req, err := http.NewRequest("GET", endpoint+"/api/stream", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 0}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("stream returned HTTP %d", resp.StatusCode)
	}

	scanner := bufio.NewScanner(resp.Body)
	count := 0
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data: ") {
			fmt.Println(strings.TrimPrefix(line, "data: "))
			count++
			if count >= limit {
				break
			}
		}
	}
	return scanner.Err()
}

func printHelp() {
	fmt.Println(`Triad Native CLI (triad)

Usage:
  triad <group> <action> [flags]

	Groups & Commands:
  onboard preflight | activate (--license-token <signedToken> | --token <signedToken>) [--bearer <operatorBearer>]
  auth    status | claim (--auto | --passcode <pw>) [--operator <id>] | login --passcode <pw> [--operator <id>] | logout
  get     health | db-health | discovery | spec | telemetry | locks | audits | dag | dag-root | seked | compliance
  locks   acquire --resource <id> [--strategy SHARDED_TRIAD|SET_NX_PX|EVALSHA] [--shards N] [--ttl ms]
          renew --key <lockKey> --owner <token> [--ttl ms]
          status --key <lockKey>
          release --key <lockKey> [--owner <token>]
          ingest --key <lockKey> [--latency ms] [--ttl ms] [--type success|failed|expired]
          flush
  telemetry step (--json '<payload>' | --node <id> --x <f> --y <f> --z <f> [--impulse] [--age-ms N])
  audit   run [--resource <id>] [--profile STANDARD|ISM_SECRET|ISM_TOP_SECRET] [--drift-fault] [--injection-test]
          verify-chain
          authorize --id <auditId> --decision <APPROVE_OVERRIDE|CONFIRM_BLOCK> [--confirm-resource <id>] --note "<text>"
  seked   eval --e <0-9> --r <0-9> --c <0-9> --d <0-9> --s <0-9> [--profile triad_runtime|seked_v1] [--face <face>] [--local]
          verify-100k [--profile triad_runtime|seked_v1] [--local]
  mcp     initialize | list | call <toolName> [--json '<argsJson>']
  stream  [--limit N]

Global Flags:
  --url <url>        Target daemon URL (alias for --endpoint)
  --endpoint <url>   Target daemon URL (default $TRIAD_ENDPOINT or http://127.0.0.1:7000)
  --token <bearer>   Operator Bearer token (default $TRIAD_TOKEN)
  --json             Emit raw JSON`)
}

func main() {
	os.Exit(run())
}

func run() int {
	args := parseArgs(os.Args[1:])
	if len(args.positional) == 0 || args.hasFlag("help") || args.positional[0] == "help" {
		printHelp()
		return 0
	}

	endpoint, err := resolveEndpoint(args.flag("url", args.flag("endpoint", "")))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	token := args.flag("token", strings.TrimSpace(os.Getenv("TRIAD_TOKEN")))

	group := args.positional[0]
	action := ""
	if len(args.positional) > 1 {
		action = args.positional[1]
	}
	arg3 := ""
	if len(args.positional) > 2 {
		arg3 = args.positional[2]
	}

	dispatchHTTP := func(method, path string, body any, extra map[string]string) int {
		code, raw, err := doRequest(endpoint, method, path, token, body, extra)
		if err != nil {
			fmt.Fprintf(os.Stderr, "request failed: %v\n", err)
			return 1
		}
		printPrettyJSON(raw)
		if code >= 200 && code < 300 {
			return 0
		}
		return 1
	}

	switch group {
	case "onboard":
		switch action {
		case "preflight":
			return dispatchHTTP("GET", "/api/onboard/preflight", nil, nil)
		case "activate":
			licTok := args.flag("license-token", "")
			hasExplicitLicFlag := licTok != ""
			if !hasExplicitLicFlag {
				if arg3 != "" {
					licTok = arg3
				} else {
					licTok = args.flag("token", args.flag("license", ""))
				}
			}
			if licTok == "" {
				fmt.Fprintln(os.Stderr, "missing --license-token or --token <signedEntitlementToken>")
				return 1
			}
			bearer := args.flag("bearer", "")
			if hasExplicitLicFlag && bearer == "" {
				bearer = token
			} else if !hasExplicitLicFlag && bearer == "" {
				bearer = strings.TrimSpace(os.Getenv("TRIAD_TOKEN"))
			}
			code, raw, err := doRequest(endpoint, "POST", "/api/license/validate", bearer, map[string]any{"signedToken": licTok}, nil)
			if err != nil {
				fmt.Fprintf(os.Stderr, "request failed: %v\n", err)
				return 1
			}
			printPrettyJSON(raw)
			if code >= 200 && code < 300 {
				return 0
			}
			return 1
		}

	case "auth":
		switch action {
		case "status":
			return dispatchHTTP("GET", "/api/auth/status", nil, nil)
		case "claim", "login":
			op := args.flag("operator", "operator-cli")
			pw := args.flag("passcode", "")
			if action == "claim" && args.hasFlag("auto") && pw == "" {
				var gErr error
				pw, gErr = generatePasscode()
				if gErr != nil {
					fmt.Fprintf(os.Stderr, "csprng error: %v\n", gErr)
					return 1
				}
				fmt.Fprintf(os.Stderr, "Generated Passcode (save securely): %s\n", pw)
			}
			if pw == "" {
				fmt.Fprintln(os.Stderr, "missing --passcode")
				return 1
			}
			p := "/api/auth/login"
			if action == "claim" {
				p = "/api/auth/setup"
			}
			return dispatchHTTP("POST", p, map[string]any{"operatorId": op, "passcode": pw}, nil)
		case "logout":
			return dispatchHTTP("POST", "/api/auth/logout", nil, nil)
		}

	case "get":
		switch action {
		case "health":
			return dispatchHTTP("GET", "/api/health", nil, nil)
		case "db-health":
			return dispatchHTTP("GET", "/api/db/verify", nil, nil)
		case "discovery":
			return dispatchHTTP("GET", "/api/discovery", nil, nil)
		case "spec":
			stage := args.flag("stage", "")
			q := ""
			if stage != "" {
				q = "?stage=" + url.QueryEscape(stage)
			}
			return dispatchHTTP("GET", "/api/spec"+q, nil, nil)
		case "compliance":
			q := ""
			if p := args.flag("profile", ""); p != "" {
				q = "?profile=" + url.QueryEscape(p)
			}
			return dispatchHTTP("GET", "/api/compliance/status"+q, nil, nil)
		case "telemetry", "logs":
			return dispatchHTTP("GET", "/api/logs", nil, nil)
		case "locks":
			return dispatchHTTP("GET", "/api/logs?view=locks", nil, nil)
		case "audits":
			q := url.Values{}
			q.Set("view", "audits")
			if c := args.flag("cursor", ""); c != "" {
				q.Set("cursor", c)
			}
			if l := args.flag("limit", ""); l != "" {
				q.Set("limit", l)
			}
			return dispatchHTTP("GET", "/api/logs?"+q.Encode(), nil, nil)
		case "seked":
			q := url.Values{}
			if f := args.flag("face", ""); f != "" {
				q.Set("face", f)
			}
			if p := args.flag("profile", ""); p != "" {
				q.Set("profile", p)
			}
			qs := ""
			if len(q) > 0 {
				qs = "?" + q.Encode()
			}
			return dispatchHTTP("GET", "/api/seked"+qs, nil, nil)
		case "dag", "dag-root":
			return dispatchHTTP("POST", "/api/mcp", map[string]any{
				"jsonrpc": "2.0",
				"method":  "tools/call",
				"params":  map[string]any{"name": "triad_get_dag_root", "arguments": map[string]any{}},
				"id":      1,
			}, nil)
		}

	case "locks":
		switch action {
		case "acquire":
			resID := args.flag("resource", "inventory_sku_993")
			strat := args.flag("strategy", "SHARDED_TRIAD")
			shards, _ := strconv.Atoi(args.flag("shards", "4"))
			ttl, _ := strconv.ParseInt(args.flag("ttl", "12000"), 10, 64)
			return dispatchHTTP("POST", "/api/locks/acquire", map[string]any{
				"resourceId": resID,
				"strategy":   strat,
				"shardCount": shards,
				"ttlMs":      ttl,
			}, nil)
		case "renew":
			k := args.flag("key", arg3)
			owner := args.flag("owner", "")
			ttl, _ := strconv.ParseInt(args.flag("ttl", "12000"), 10, 64)
			return dispatchHTTP("POST", "/api/locks/renew", map[string]any{
				"key":        k,
				"ownerToken": owner,
				"ttlMs":      ttl,
			}, nil)
		case "status":
			k := args.flag("key", arg3)
			if k == "" {
				fmt.Fprintln(os.Stderr, "missing --key")
				return 1
			}
			return dispatchHTTP("GET", "/api/locks/status/"+url.PathEscape(k), nil, nil)
		case "release":
			k := args.flag("key", arg3)
			if k == "" {
				fmt.Fprintln(os.Stderr, "missing --key")
				return 1
			}
			extra := map[string]string{}
			if owner := args.flag("owner", ""); owner != "" {
				extra["X-Lock-Owner"] = owner
			}
			return dispatchHTTP("DELETE", "/api/logs/lock/"+url.PathEscape(k), nil, extra)
		case "ingest":
			k := args.flag("key", "lock:payment_charge:115:b1")
			lat, _ := strconv.ParseFloat(args.flag("latency", "0.12"), 64)
			ttl, _ := strconv.ParseInt(args.flag("ttl", "12000"), 10, 64)
			typ := args.flag("type", "success")
			return dispatchHTTP("POST", "/api/logs", map[string]any{
				"key":       k,
				"operation": "TELEMETRY_INGEST",
				"type":      typ,
				"latency":   lat,
				"duration":  ttl,
			}, nil)
		case "flush":
			return dispatchHTTP("DELETE", "/api/logs", nil, nil)
		}

	case "telemetry":
		if action == "step" {
			if rawJSON := args.flag("json", ""); rawJSON != "" {
				var body map[string]any
				if err := json.Unmarshal([]byte(rawJSON), &body); err != nil {
					fmt.Fprintf(os.Stderr, "invalid --json: %v\n", err)
					return 1
				}
				return dispatchHTTP("POST", "/api/telemetry/step", body, nil)
			}
			nodeID := args.flag("node", "node-01")
			x, _ := strconv.ParseFloat(args.flag("x", "0"), 64)
			y, _ := strconv.ParseFloat(args.flag("y", "0"), 64)
			z, _ := strconv.ParseFloat(args.flag("z", "0"), 64)
			age, _ := strconv.ParseInt(args.flag("age-ms", "16"), 10, 64)
			return dispatchHTTP("POST", "/api/telemetry/step", map[string]any{
				"dtSec": 0.016,
				"nodes": []map[string]any{{
					"nodeId":      nodeID,
					"pReal":       []float64{x, y, z},
					"isImpulse":   args.hasFlag("impulse"),
					"signalAgeMs": age,
					"timestampMs": time.Now().UnixMilli(),
				}},
			}, nil)
		}

	case "audit":
		switch action {
		case "run":
			return dispatchHTTP("POST", "/api/audit", map[string]any{
				"targetResource":    args.flag("resource", "inventory_sku_993"),
				"ismProfile":        args.flag("profile", "ISM_SECRET"),
				"forceAnomaly":      args.hasFlag("drift-fault"),
				"simulateInjection": args.hasFlag("injection-test"),
			}, nil)
		case "verify-chain":
			return dispatchHTTP("GET", "/api/audit/verify-chain", nil, nil)
		case "authorize":
			id := args.flag("id", "")
			dec := args.flag("decision", "")
			note := args.flag("note", "")
			if id == "" || dec == "" || note == "" {
				fmt.Fprintln(os.Stderr, "missing --id, --decision, or --note")
				return 1
			}
			authBody := map[string]any{
				"decision":      dec,
				"justification": note,
			}
			if conf := args.flag("confirm-resource", ""); conf != "" {
				authBody["confirmResourceId"] = conf
			}
			return dispatchHTTP("POST", "/api/audit/"+url.PathEscape(id)+"/authorize", authBody, nil)
		}

	case "seked":
		switch action {
		case "eval":
			e, _ := strconv.Atoi(args.flag("e", "7"))
			r, _ := strconv.Atoi(args.flag("r", "2"))
			c, _ := strconv.Atoi(args.flag("c", "8"))
			d, _ := strconv.Atoi(args.flag("d", "6"))
			s, _ := strconv.Atoi(args.flag("s", "8"))
			prof := args.flag("profile", "triad_runtime")
			face := args.flag("face", "swarm")
			if args.hasFlag("local") {
				ev, err := seked.EvaluateState(
					seked.Primitives{E: uint8(e), R: uint8(r), C: uint8(c), D: uint8(d), S: uint8(s)},
					prof,
					face,
					seked.DefaultDeltaMm(),
				)
				if err != nil {
					fmt.Fprintf(os.Stderr, "error: %v\n", err)
					return 1
				}
				b, _ := json.MarshalIndent(ev, "", "  ")
				fmt.Println(string(b))
				return 0
			}
			return dispatchHTTP("POST", "/api/seked/evaluate", map[string]any{
				"e": e, "r": r, "c": c, "d": d, "s": s,
				"profile": prof,
				"face":    face,
			}, nil)
		case "verify-100k":
			prof := args.flag("profile", "triad_runtime")
			if args.hasFlag("local") {
				rep := seked.Verify100kMatrix(prof)
				b, _ := json.MarshalIndent(rep, "", "  ")
				fmt.Println(string(b))
				if rep.ZeroSingularities {
					return 0
				}
				return 1
			}
			return dispatchHTTP("POST", "/api/seked/verify-100k", map[string]any{"profile": prof}, nil)
		}

	case "mcp":
		switch action {
		case "initialize", "list":
			m := "initialize"
			if action == "list" {
				m = "tools/list"
			}
			return dispatchHTTP("POST", "/api/mcp", map[string]any{
				"jsonrpc": "2.0",
				"method":  m,
				"params":  map[string]any{},
				"id":      1,
			}, nil)
		case "call":
			tool := arg3
			if tool == "" {
				tool = args.flag("tool", "")
			}
			if tool == "" {
				fmt.Fprintln(os.Stderr, "specify tool name: triad mcp call <toolName>")
				return 1
			}
			var parsedArgs any = map[string]any{}
			if raw := args.flag("json", ""); raw != "" {
				if err := json.Unmarshal([]byte(raw), &parsedArgs); err != nil {
					fmt.Fprintf(os.Stderr, "invalid --json: %v\n", err)
					return 1
				}
			}
			return dispatchHTTP("POST", "/api/mcp", map[string]any{
				"jsonrpc": "2.0",
				"method":  "tools/call",
				"params":  map[string]any{"name": tool, "arguments": parsedArgs},
				"id":      2,
			}, nil)
		}

	case "stream":
		limit, _ := strconv.Atoi(args.flag("limit", "5"))
		if limit <= 0 {
			limit = 5
		}
		if err := runStream(endpoint, token, limit); err != nil {
			fmt.Fprintf(os.Stderr, "stream error: %v\n", err)
			return 1
		}
		return 0
	}

	printHelp()
	return 1
}
