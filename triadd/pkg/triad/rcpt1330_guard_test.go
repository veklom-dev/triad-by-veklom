package triad

import (
	"math"
	"testing"
)

func TestRcpt1330LutGuardParity(t *testing.T) {
	benign := Rcpt1330Input{CacheMissRate: 4.0, PageFaultCount: 0, ProducerHeartbeatTimeout: false}
	if v := EvaluateRcpt1330Lut(benign, false); !v.Allowed || v.ViolationBitmask != 0 {
		t.Fatalf("expected benign ALLOW, got %+v", v)
	}
	if v := EvaluateRcpt1330Lut(benign, true); v.Allowed || v.ViolationBitmask != BitEStopHalted {
		t.Fatalf("expected E_STOP_HALTED, got %+v", v)
	}
	if v := EvaluateRcpt1330Lut(Rcpt1330Input{CacheMissRate: 12.5}, false); v.Allowed || v.RuleID != "R-1330-G1" {
		t.Fatalf("expected R-1330-G1 block, got %+v", v)
	}
	if v := EvaluateRcpt1330Lut(Rcpt1330Input{PageFaultCount: 1}, false); v.Allowed || v.RuleID != "R-1330-G2" {
		t.Fatalf("expected R-1330-G2 block, got %+v", v)
	}
	if v := EvaluateRcpt1330Lut(Rcpt1330Input{ProducerHeartbeatTimeout: true}, false); v.Allowed || v.RuleID != "R-1330-G3" {
		t.Fatalf("expected R-1330-G3 block, got %+v", v)
	}
	if v := EvaluateRcpt1330Lut(Rcpt1330Input{CacheMissRate: math.NaN()}, false); v.Allowed || v.ViolationBitmask != BitSchemaInvalid {
		t.Fatalf("expected NaN fail-closed block, got %+v", v)
	}
}
