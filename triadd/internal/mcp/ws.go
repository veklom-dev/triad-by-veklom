package mcp

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	wsMagicGUID     = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsMaxPayloadLen = 1024 * 1024
)

func computeWebSocketAccept(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, strings.TrimSpace(key)+wsMagicGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func readWSFrame(r *bufio.Reader) (opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	opcode = hdr[0] & 0x0f
	masked := (hdr[1] & 0x80) != 0
	length := uint64(hdr[1] & 0x7f)

	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}

	if length > wsMaxPayloadLen {
		return 0, nil, errors.New("websocket frame exceeds 256KB limit")
	}

	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(r, maskKey[:]); err != nil {
			return 0, nil, err
		}
	}

	payload = make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
	}
	return opcode, payload, nil
}

func writeWSFrame(w *bufio.Writer, opcode byte, payload []byte) error {
	var hdr [10]byte
	hdr[0] = 0x80 | (opcode & 0x0f)
	n := len(payload)
	var hdrLen int
	switch {
	case n < 126:
		hdr[1] = byte(n)
		hdrLen = 2
	case n <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hdrLen = 10
	}
	if _, err := w.Write(hdr[:hdrLen]); err != nil {
		return err
	}
	if n > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return w.Flush()
}

// handleWsTelemetry upgrades authenticated operator connections to RFC 6455 WebSocket
// for low-latency bidirectional telemetry stepping into triad-core.
func (s *Server) handleWsTelemetry(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAuth(w, r); !ok {
		return
	}
	if s.core == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "triad-core bridge unavailable"})
		return
	}

	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") ||
		!strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
		writeJSON(w, http.StatusUpgradeRequired, map[string]any{"error": "WebSocket upgrade headers required"})
		return
	}
	wsKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if wsKey == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Sec-WebSocket-Key header required"})
		return
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		trustedHost, _ := s.resolveTrustedHostAndProto(r)
		if !isAllowedOrigin(origin, trustedHost) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "WebSocket Origin not permitted"})
			return
		}
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "HTTP server does not support WebSocket hijacking"})
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()

	accept := computeWebSocketAccept(wsKey)
	handshake := fmt.Sprintf(
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
		accept,
	)
	if _, err := rw.WriteString(handshake); err != nil {
		return
	}
	if err := rw.Flush(); err != nil {
		return
	}

	for {
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		opcode, payload, err := readWSFrame(rw.Reader)
		if err != nil {
			return
		}
		switch opcode {
		case 0x8: // Close
			_ = writeWSFrame(rw.Writer, 0x8, nil)
			return
		case 0x9: // Ping
			if err := writeWSFrame(rw.Writer, 0xA, payload); err != nil {
				return
			}
		case 0xA: // Pong
			continue
		case 0x1, 0x2: // Text or Binary JSON payload
			var body map[string]any
			if err := json.Unmarshal(payload, &body); err != nil {
				errMsg, _ := json.Marshal(map[string]any{"error": "invalid telemetry JSON frame"})
				if wErr := writeWSFrame(rw.Writer, 0x1, errMsg); wErr != nil {
					return
				}
				continue
			}
			rawNodes, _ := body["nodes"].([]any)
			if len(rawNodes) == 0 {
				errMsg, _ := json.Marshal(map[string]any{"error": "telemetry frame requires non-empty nodes array"})
				if wErr := writeWSFrame(rw.Writer, 0x1, errMsg); wErr != nil {
					return
				}
				continue
			}
			res, err := s.core.StepTelemetry(r.Context(), body)
			if err != nil {
				errMsg, _ := json.Marshal(map[string]any{"error": "triad-core step failed: " + err.Error()})
				if wErr := writeWSFrame(rw.Writer, 0x1, errMsg); wErr != nil {
					return
				}
				continue
			}
			s.recordTelemetryNodes(res)
			if err := writeWSFrame(rw.Writer, 0x1, res); err != nil {
				return
			}
		}
	}
}
