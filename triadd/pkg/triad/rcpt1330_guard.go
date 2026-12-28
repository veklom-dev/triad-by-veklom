package triad

import "math"

// RCPT-1330 Constant-Time Bitwise LUT Guard Spine (48 bytes, 8 entries).
// Mirrors triad-core/src/rcpt1330_guard.rs 1-to-1 for Go triadd handlers.

const (
	BitSchemaInvalid uint32 = 0x80000000
	BitEStopHalted   uint32 = 0x40000000
)

type Rcpt1330Input struct {
	CacheMissRate            float64
	PageFaultCount           float64
	ProducerHeartbeatTimeout bool
}

type Rcpt1330Verdict struct {
	Decision           string
	Allowed            bool
	RuleID             string
	PlainEnglishReason string
	ViolationBitmask   uint32
}

var (
	rcpt1330VerdictLUT = [8]uint8{0, 1, 1, 1, 1, 1, 1, 1}
	rcpt1330IndexLUT   = [8]uint8{255, 0, 1, 0, 2, 0, 1, 0}
	rcpt1330BitmaskLUT = [8]uint32{0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7}
	rcpt1330RuleIDs    = [3]string{"R-1330-G1", "R-1330-G2", "R-1330-G3"}
	rcpt1330Reasons    = [3]string{
		"Block the action whenever cache miss rate exceeds 10 %.",
		"Block the action whenever page fault count exceeds 0 %.",
		"Block the action whenever producer heartbeat timeout is flagged (Process Crash Recovery).",
	}
)

// EvaluateRcpt1330Lut evaluates the 48-byte constant-time bitwise LUT guard.
func EvaluateRcpt1330Lut(in Rcpt1330Input, eStopHalted bool) Rcpt1330Verdict {
	if eStopHalted {
		return Rcpt1330Verdict{
			Decision:           "BLOCK",
			Allowed:            false,
			RuleID:             "E_STOP_HALTED",
			PlainEnglishReason: "Human E-Stop (HTTP 423) is active: SHM ring halted.",
			ViolationBitmask:   BitEStopHalted,
		}
	}
	if math.IsNaN(in.CacheMissRate) || math.IsInf(in.CacheMissRate, 0) {
		return Rcpt1330Verdict{
			Decision:           "BLOCK",
			Allowed:            false,
			RuleID:             "R-1330-NUMERIC",
			PlainEnglishReason: "Blocked: cache_miss_rate is invalid or not a normal finite number.",
			ViolationBitmask:   BitSchemaInvalid,
		}
	}
	if math.IsNaN(in.PageFaultCount) || math.IsInf(in.PageFaultCount, 0) {
		return Rcpt1330Verdict{
			Decision:           "BLOCK",
			Allowed:            false,
			RuleID:             "R-1330-NUMERIC",
			PlainEnglishReason: "Blocked: page_fault_count is invalid or not a normal finite number.",
			ViolationBitmask:   BitSchemaInvalid,
		}
	}

	var stateIdx uint32
	if in.CacheMissRate > 10.0 {
		stateIdx |= 1 << 0
	}
	if in.PageFaultCount > 0.0 {
		stateIdx |= 1 << 1
	}
	if in.ProducerHeartbeatTimeout {
		stateIdx |= 1 << 2
	}

	var decisionCode uint32
	var winningRuleIdx uint32
	var violationBitmask uint32
	for i := uint32(0); i < 8; i++ {
		diff := i ^ stateIdx
		isZero := ((diff | (0 - diff)) >> 31) ^ 1
		eqMask := 0 - isZero
		decisionCode |= uint32(rcpt1330VerdictLUT[i]) & eqMask
		winningRuleIdx |= uint32(rcpt1330IndexLUT[i]) & eqMask
		violationBitmask |= rcpt1330BitmaskLUT[i] & eqMask
	}

	if decisionCode != 0 && int(winningRuleIdx) < len(rcpt1330RuleIDs) {
		dec := "BLOCK"
		if decisionCode == 2 {
			dec = "ESCALATE"
		}
		return Rcpt1330Verdict{
			Decision:           dec,
			Allowed:            false,
			RuleID:             rcpt1330RuleIDs[winningRuleIdx],
			PlainEnglishReason: rcpt1330Reasons[winningRuleIdx],
			ViolationBitmask:   violationBitmask,
		}
	}

	return Rcpt1330Verdict{
		Decision:           "ALLOW",
		Allowed:            true,
		RuleID:             "ALLOW_VERIFIED",
		PlainEnglishReason: "All safety rules passed.",
		ViolationBitmask:   0,
	}
}
