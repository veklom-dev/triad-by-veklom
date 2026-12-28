package seked

import (
	"encoding/hex"
	"errors"
	"testing"
)

func TestWireFrameEncodeDecodeAndCRC32CBitFlip(t *testing.T) {
	// For (E=7, R=2, C=8, D=6, S=8): Sigma=4.3333, CI=2.6667, SI=1.2308 (<1.5) -> EXECUTE
	pExec := Primitives{E: 7, R: 2, C: 8, D: 6, S: 8}
	evalExec, err := EvaluateState(pExec, "triad_runtime", "swarm", DefaultDeltaMm())
	if err != nil {
		t.Fatalf("unexpected evaluation error: %v", err)
	}
	if evalExec.Directive != "EXECUTE" {
		t.Fatalf("expected EXECUTE for (7,2,8,6,8), got %s", evalExec.Directive)
	}

	// For (E=5, R=1, C=8, D=5, S=8): Sigma=5.0, CI=4.0, SI=1.6 -> EXPAND
	p := Primitives{E: 5, R: 1, C: 8, D: 5, S: 8}
	eval, err := EvaluateState(p, "triad_runtime", "swarm", DefaultDeltaMm())
	if err != nil {
		t.Fatalf("unexpected evaluation error: %v", err)
	}
	if eval.Directive != "EXPAND" {
		t.Fatalf("expected EXPAND, got %s", eval.Directive)
	}
	if eval.WireFrame.FrameBytes != 23 {
		t.Fatalf("expected 23 bytes, got %d", eval.WireFrame.FrameBytes)
	}

	raw, err := hex.DecodeString(eval.WireFrame.FrameHex)
	if err != nil {
		t.Fatalf("hex decode failed: %v", err)
	}
	decoded, err := DecodeWireFrame(raw)
	if err != nil {
		t.Fatalf("wire frame decode failed: %v", err)
	}
	if decoded.Primitives != p || decoded.Directive != "EXPAND" || decoded.Profile != "triad_runtime" || decoded.Face != "swarm" {
		t.Fatalf("decoded frame mismatch: %+v", decoded)
	}
	if decoded.CRC32CHex != eval.WireFrame.CRC32CHex || decoded.SHA256Digest != eval.WireFrame.SHA256Digest {
		t.Fatalf("digest mismatch on roundtrip")
	}

	// Flip 1 bit in frame body -> CRC32C check must fail
	raw[8] ^= 0x01
	if _, err := DecodeWireFrame(raw); !errors.Is(err, ErrWireFrame) {
		t.Fatalf("expected ErrWireFrame on bit-flip, got %v", err)
	}
}

func TestVerify100kMatrixZeroSingularities(t *testing.T) {
	for _, prof := range []string{"triad_runtime", "seked_v1"} {
		rep := Verify100kMatrix(prof)
		if rep.TotalStatesEvaluated != 100000 {
			t.Fatalf("%s: expected 100000 states, got %d", prof, rep.TotalStatesEvaluated)
		}
		if !rep.ZeroSingularities || rep.NaNCount != 0 || rep.InfCount != 0 || rep.DivZeroCount != 0 {
			t.Fatalf("%s: singularity detected: %+v", prof, rep)
		}
		sum := 0
		for _, c := range rep.Distribution {
			sum += c
		}
		if sum != 100000 {
			t.Fatalf("%s: distribution sum %d != 100000", prof, sum)
		}
	}
}
