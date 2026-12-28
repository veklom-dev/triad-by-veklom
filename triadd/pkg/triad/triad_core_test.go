package triad

import (
	"math"
	"testing"
)

func TestTriadCoreFFIAndNativeParity(t *testing.T) {
	execState := State{E: 7, R: 2, C: 8, D: 6, S: 8}
	ratios := EvaluateRatios(execState)
	if math.Abs(ratios.Sigma-4.3333) > 1e-4 {
		t.Fatalf("unexpected sigma %.4f (backend=%s)", ratios.Sigma, Backend())
	}
	if dir := EvaluateDirective(execState, 1); dir != 6 {
		t.Fatalf("expected EXECUTE (6), got %d (backend=%s)", dir, Backend())
	}

	expandState := State{E: 5, R: 1, C: 8, D: 5, S: 8}
	if dir := EvaluateDirective(expandState, 1); dir != 8 {
		t.Fatalf("expected EXPAND (8), got %d (backend=%s)", dir, Backend())
	}

	frame, err := EncodeWireFrame(expandState, 1, 2, 0.24, -0.11, 0.18, false)
	if err != nil {
		t.Fatalf("EncodeWireFrame failed: %v", err)
	}
	if frame[0] != 0x53 || frame[1] != 0x4b {
		t.Fatalf("invalid wire magic %x %x", frame[0], frame[1])
	}

	summary := Run100KMatrixCheck(1)
	if summary.TotalStates != 100000 || !summary.ZeroSingularities || summary.CRC32C == 0 {
		t.Fatalf("unexpected 100k matrix summary: %+v", summary)
	}
}
