package seked

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"math"
	"strings"
	"time"
)

var (
	ErrInvalidSekedInput = errors.New("invalid SEKED primitive or parameter")
	ErrWireFrame         = errors.New("invalid SEKED 23-byte wire frame")

	castagnoliTable = crc32.MakeTable(crc32.Castagnoli)

	Directives = [9]string{
		"HALT",
		"WAIT",
		"STABILIZE",
		"GRIND",
		"CLARIFY",
		"FORTIFY",
		"EXECUTE",
		"SCALE BACK",
		"EXPAND",
	}

	DirectiveGuidance = map[string]string{
		"HALT":       "Immediate stop — drop non-essential workloads, isolate affected shards, and lock mutation gates.",
		"WAIT":       "Hold state transitions — accumulate signal clarity before releasing buffered writes or motion vectors.",
		"STABILIZE":  "Dampen oscillations — tighten Kelvin-Voigt recovery and throttle burst ingress until integrity rises.",
		"GRIND":      "High-resistance steady execution — maintain disciplined throughput under heavy contention or friction.",
		"CLARIFY":    "Resolve signal ambiguity — enforce schema & Merkle verification before committing state deltas.",
		"FORTIFY":    "Reinforce structural margins — rebalance shards and refresh TTL leases before scaling load.",
		"EXECUTE":    "Nominal forward commit — signal clarity and motive force satisfy operational guardrails.",
		"SCALE BACK": "Trim excess velocity — prevent overshoot by shedding low-priority slots and clamping deadband.",
		"EXPAND":     "Maximum headroom confirmed — safely widen concurrency shards and dispatch full swarm throughput.",
	}

	faceIndex = map[string]uint8{
		"swarm":   0,
		"fintech": 1,
		"spatial": 2,
		"audit":   3,
		"ingest":  4,
	}

	indexToFace = [5]string{"swarm", "fintech", "spatial", "audit", "ingest"}
)

type Primitives struct {
	E uint8 `json:"e"`
	R uint8 `json:"r"`
	C uint8 `json:"c"`
	D uint8 `json:"d"`
	S uint8 `json:"s"`
}

type Ratios struct {
	Sigma float64 `json:"sigma"`
	CI    float64 `json:"ci"`
	SI    float64 `json:"si"`
}

type DeltaMm struct {
	DX                 float64 `json:"dx"`
	DY                 float64 `json:"dy"`
	DZ                 float64 `json:"dz"`
	DeadbandSuppressed bool    `json:"deadbandSuppressed"`
}

type WireFrame struct {
	FrameBytes   int    `json:"frameBytes"`
	FrameHex     string `json:"frameHex"`
	CRC32CHex    string `json:"crc32cHex"`
	SHA256Digest string `json:"sha256Digest"`
}

type DecodedWireFrame struct {
	Profile            string     `json:"profile"`
	Face               string     `json:"face"`
	Primitives         Primitives `json:"primitives"`
	Directive          string     `json:"directive"`
	DirectiveIndex     uint8      `json:"directiveIndex"`
	SigmaMilli         int16      `json:"sigmaMilli"`
	CIMilli            int16      `json:"ciMilli"`
	SIMilli            int16      `json:"siMilli"`
	DXCentiMm          int16      `json:"dxCentiMm"`
	DYCentiMm          int16      `json:"dyCentiMm"`
	DZCentiMm          int16      `json:"dzCentiMm"`
	DeadbandSuppressed bool       `json:"deadbandSuppressed"`
	CRC32CHex          string     `json:"crc32cHex"`
	SHA256Digest       string     `json:"sha256Digest"`
}

type Evaluation struct {
	Profile        string     `json:"profile"`
	Face           string     `json:"face"`
	Primitives     Primitives `json:"primitives"`
	Ratios         Ratios     `json:"ratios"`
	Directive      string     `json:"directive"`
	DirectiveIndex int        `json:"directiveIndex"`
	ActionGuidance string     `json:"actionGuidance"`
	WireFrame      WireFrame  `json:"wireFrame"`
	EvaluatedAt    string     `json:"evaluatedAt"`
}

type SampleVectorResult struct {
	Vector    string  `json:"vector"`
	Sigma     float64 `json:"sigma"`
	CI        float64 `json:"ci"`
	SI        float64 `json:"si"`
	Directive string  `json:"directive"`
}

type MatrixVerificationReport struct {
	Profile              string               `json:"profile"`
	TotalStatesEvaluated int                  `json:"totalStatesEvaluated"`
	ZeroSingularities    bool                 `json:"zeroSingularities"`
	NaNCount             int                  `json:"nanCount"`
	InfCount             int                  `json:"infCount"`
	DivZeroCount         int                  `json:"divZeroCount"`
	ElapsedMs            float64              `json:"elapsedMs"`
	UsPerState           float64              `json:"usPerState"`
	Distribution         map[string]int       `json:"distribution"`
	CRC32CHex            string               `json:"crc32cHex"`
	SHA256Digest         string               `json:"sha256Digest"`
	SampleVectors        []SampleVectorResult `json:"sampleVectors"`
	VerifiedAt           string               `json:"verifiedAt"`
}

func ComputeCRC32C(data []byte) uint32 {
	return crc32.Checksum(data, castagnoliTable)
}

func FormatCRC32CHex(crc uint32) string {
	return fmt.Sprintf("%08X", crc)
}

func ValidatePrimitives(p Primitives) error {
	if p.E > 9 || p.R > 9 || p.C > 9 || p.D > 9 || p.S > 9 {
		return fmt.Errorf("%w: primitives must be in 0..9", ErrInvalidSekedInput)
	}
	return nil
}

func round4(val float64) float64 {
	return math.Round(val*10000.0) / 10000.0
}

func clampInt16(val float64) int16 {
	r := math.Round(val)
	if r <= math.MinInt16 {
		return math.MinInt16
	}
	if r >= math.MaxInt16 {
		return math.MaxInt16
	}
	return int16(r)
}

func ComputeRatios(p Primitives) Ratios {
	ed := float64(p.E + p.D)
	rDenom := float64(p.R + 1)
	sigma := ed / rDenom
	ci := float64(p.C) / rDenom
	var si float64
	if p.E+p.D > 0 {
		si = float64(2*p.S) / ed
	} else {
		si = float64(2 * p.S)
	}
	return Ratios{
		Sigma: round4(sigma),
		CI:    round4(ci),
		SI:    round4(si),
	}
}

func EvaluateDirective(p Primitives, r Ratios, profile string) (string, int) {
	if profile == "seked_v1" {
		if r.Sigma < 1.0 {
			return "HALT", 0
		}
		if r.Sigma < 2.0 {
			if r.CI < 0.5 {
				return "WAIT", 1
			}
			if r.SI < 0.5 {
				return "STABILIZE", 2
			}
			return "GRIND", 3
		}
		if r.Sigma < 4.0 {
			if r.CI < 0.5 {
				return "CLARIFY", 4
			}
			if r.SI < 0.5 {
				return "FORTIFY", 5
			}
			return "EXECUTE", 6
		}
		if r.Sigma < 6.0 {
			if r.SI < 1.0 {
				return "SCALE BACK", 7
			}
			return "EXPAND", 8
		}
		return "SCALE BACK", 7
	}

	if p.R >= 8 && p.C <= 2 {
		return "HALT", 0
	}
	if r.Sigma >= 3.0 && r.CI >= 2.0 && r.SI >= 1.5 {
		return "EXPAND", 8
	}
	if r.Sigma >= 2.0 && r.CI >= 1.5 {
		return "EXECUTE", 6
	}
	if r.Sigma >= 1.5 && p.S <= 3 {
		return "FORTIFY", 5
	}
	if r.Sigma >= 1.0 && r.CI < 0.5 {
		return "CLARIFY", 4
	}
	if r.Sigma >= 1.0 && r.SI < 0.8 {
		return "STABILIZE", 2
	}
	if p.R >= 5 && p.D >= 6 && p.S >= 5 {
		return "GRIND", 3
	}
	if r.Sigma < 0.5 && p.D <= 2 {
		return "WAIT", 1
	}
	return "SCALE BACK", 7
}

func NormalizeProfile(profile string) string {
	if strings.EqualFold(strings.TrimSpace(profile), "seked_v1") {
		return "seked_v1"
	}
	return "triad_runtime"
}

func NormalizeFace(face string) string {
	f := strings.ToLower(strings.TrimSpace(face))
	if _, ok := faceIndex[f]; ok {
		return f
	}
	return "swarm"
}

func DefaultDeltaMm() DeltaMm {
	return DeltaMm{
		DX:                 0.24,
		DY:                 -0.11,
		DZ:                 0.18,
		DeadbandSuppressed: false,
	}
}

func EncodeWireFrame(p Primitives, ratios Ratios, directiveIdx int, profile string, face string, delta DeltaMm) ([23]byte, WireFrame) {
	var frame [23]byte
	prof := NormalizeProfile(profile)
	f := NormalizeFace(face)
	var profBit uint8
	if prof == "triad_runtime" {
		profBit = 1
	}
	dirByte := uint8(directiveIdx & 0x0f)

	frame[0] = 0x53 // 'S'
	frame[1] = 0x4b // 'K'
	frame[2] = (profBit << 4) | (faceIndex[f] & 0x0f)
	frame[3] = ((p.E & 0x0f) << 4) | (p.R & 0x0f)
	frame[4] = ((p.C & 0x0f) << 4) | (p.D & 0x0f)
	frame[5] = ((p.S & 0x0f) << 4) | dirByte

	binary.BigEndian.PutUint16(frame[6:8], uint16(clampInt16(ratios.Sigma*1000.0)))
	binary.BigEndian.PutUint16(frame[8:10], uint16(clampInt16(ratios.CI*1000.0)))
	binary.BigEndian.PutUint16(frame[10:12], uint16(clampInt16(ratios.SI*1000.0)))
	binary.BigEndian.PutUint16(frame[12:14], uint16(clampInt16(delta.DX*100.0)))
	binary.BigEndian.PutUint16(frame[14:16], uint16(clampInt16(delta.DY*100.0)))
	binary.BigEndian.PutUint16(frame[16:18], uint16(clampInt16(delta.DZ*100.0)))

	var flags uint8
	if delta.DeadbandSuppressed {
		flags |= 0x01
	}
	flags |= (dirByte & 0x0f) << 1
	frame[18] = flags

	crc := ComputeCRC32C(frame[0:19])
	binary.BigEndian.PutUint32(frame[19:23], crc)

	sum := sha256.Sum256(frame[:])
	wf := WireFrame{
		FrameBytes:   23,
		FrameHex:     hex.EncodeToString(frame[:]),
		CRC32CHex:    FormatCRC32CHex(crc),
		SHA256Digest: hex.EncodeToString(sum[:]),
	}
	return frame, wf
}

func DecodeWireFrame(raw []byte) (*DecodedWireFrame, error) {
	if len(raw) != 23 {
		return nil, fmt.Errorf("%w: expected 23 bytes, got %d", ErrWireFrame, len(raw))
	}
	if raw[0] != 0x53 || raw[1] != 0x4b {
		return nil, fmt.Errorf("%w: invalid magic header", ErrWireFrame)
	}
	expectedCRC := ComputeCRC32C(raw[0:19])
	actualCRC := binary.BigEndian.Uint32(raw[19:23])
	if expectedCRC != actualCRC {
		return nil, fmt.Errorf("%w: CRC32C mismatch (expected %08X, got %08X)", ErrWireFrame, expectedCRC, actualCRC)
	}

	profile := "seked_v1"
	if ((raw[2] >> 4) & 0x0f) == 1 {
		profile = "triad_runtime"
	}
	fIdx := int(raw[2] & 0x0f)
	if fIdx >= len(indexToFace) {
		return nil, fmt.Errorf("%w: invalid face index %d", ErrWireFrame, fIdx)
	}

	p := Primitives{
		E: (raw[3] >> 4) & 0x0f,
		R: raw[3] & 0x0f,
		C: (raw[4] >> 4) & 0x0f,
		D: raw[4] & 0x0f,
		S: (raw[5] >> 4) & 0x0f,
	}
	if err := ValidatePrimitives(p); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrWireFrame, err)
	}

	dirIdx := raw[5] & 0x0f
	flagDirIdx := (raw[18] >> 1) & 0x0f
	if dirIdx != flagDirIdx || int(dirIdx) >= len(Directives) {
		return nil, fmt.Errorf("%w: invalid or mismatched directive index %d/%d", ErrWireFrame, dirIdx, flagDirIdx)
	}

	sum := sha256.Sum256(raw)
	return &DecodedWireFrame{
		Profile:            profile,
		Face:               indexToFace[fIdx],
		Primitives:         p,
		Directive:          Directives[dirIdx],
		DirectiveIndex:     dirIdx,
		SigmaMilli:         int16(binary.BigEndian.Uint16(raw[6:8])),
		CIMilli:            int16(binary.BigEndian.Uint16(raw[8:10])),
		SIMilli:            int16(binary.BigEndian.Uint16(raw[10:12])),
		DXCentiMm:          int16(binary.BigEndian.Uint16(raw[12:14])),
		DYCentiMm:          int16(binary.BigEndian.Uint16(raw[14:16])),
		DZCentiMm:          int16(binary.BigEndian.Uint16(raw[16:18])),
		DeadbandSuppressed: (raw[18] & 0x01) != 0,
		CRC32CHex:          FormatCRC32CHex(actualCRC),
		SHA256Digest:       hex.EncodeToString(sum[:]),
	}, nil
}

func EvaluateState(p Primitives, profile string, face string, delta DeltaMm) (*Evaluation, error) {
	if err := ValidatePrimitives(p); err != nil {
		return nil, err
	}
	prof := NormalizeProfile(profile)
	f := NormalizeFace(face)
	ratios := ComputeRatios(p)
	directive, dirIdx := EvaluateDirective(p, ratios, prof)
	_, wf := EncodeWireFrame(p, ratios, dirIdx, prof, f, delta)

	return &Evaluation{
		Profile:        prof,
		Face:           f,
		Primitives:     p,
		Ratios:         ratios,
		Directive:      directive,
		DirectiveIndex: dirIdx,
		ActionGuidance: DirectiveGuidance[directive],
		WireFrame:      wf,
		EvaluatedAt:    time.Now().UTC().Format(time.RFC3339Nano),
	}, nil
}

func Verify100kMatrix(profile string) *MatrixVerificationReport {
	started := time.Now()
	prof := NormalizeProfile(profile)
	dist := make(map[string]int, 9)
	for _, d := range Directives {
		dist[d] = 0
	}

	nanCount := 0
	infCount := 0
	divZeroCount := 0
	totalStates := 0
	directiveBuf := make([]byte, 100000)

	for e := uint8(0); e <= 9; e++ {
		for r := uint8(0); r <= 9; r++ {
			rDenom := float64(r + 1)
			if rDenom == 0 {
				divZeroCount++
			}
			for c := uint8(0); c <= 9; c++ {
				ci := float64(c) / rDenom
				for d := uint8(0); d <= 9; d++ {
					ed := float64(e + d)
					sigma := ed / rDenom
					for s := uint8(0); s <= 9; s++ {
						var si float64
						if e+d > 0 {
							si = float64(2*s) / ed
						} else {
							si = float64(2 * s)
						}
						if math.IsNaN(sigma) || math.IsNaN(ci) || math.IsNaN(si) {
							nanCount++
						}
						if math.IsInf(sigma, 0) || math.IsInf(ci, 0) || math.IsInf(si, 0) {
							infCount++
						}
						p := Primitives{E: e, R: r, C: c, D: d, S: s}
						dir, dirIdx := EvaluateDirective(p, Ratios{Sigma: sigma, CI: ci, SI: si}, prof)
						dist[dir]++
						directiveBuf[totalStates] = byte(dirIdx)
						totalStates++
					}
				}
			}
		}
	}

	elapsedMs := math.Max(0.01, float64(time.Since(started).Microseconds())/1000.0)
	elapsedMs = math.Round(elapsedMs*100.0) / 100.0
	usPerState := math.Round(((elapsedMs*1000.0)/float64(totalStates))*1000.0) / 1000.0

	crc := ComputeCRC32C(directiveBuf)
	sum := sha256.Sum256(directiveBuf)

	sampleCoords := []Primitives{
		{E: 0, R: 0, C: 0, D: 0, S: 0},
		{E: 9, R: 9, C: 9, D: 9, S: 9},
		{E: 9, R: 0, C: 9, D: 9, S: 9},
		{E: 8, R: 1, C: 9, D: 7, S: 8},
		{E: 2, R: 9, C: 1, D: 2, S: 3},
	}
	samples := make([]SampleVectorResult, 0, len(sampleCoords))
	for _, v := range sampleCoords {
		ratios := ComputeRatios(v)
		dir, _ := EvaluateDirective(v, ratios, prof)
		samples = append(samples, SampleVectorResult{
			Vector:    fmt.Sprintf("%d%d%d%d%d", v.E, v.R, v.C, v.D, v.S),
			Sigma:     ratios.Sigma,
			CI:        ratios.CI,
			SI:        ratios.SI,
			Directive: dir,
		})
	}

	return &MatrixVerificationReport{
		Profile:              prof,
		TotalStatesEvaluated: totalStates,
		ZeroSingularities:    nanCount == 0 && infCount == 0 && divZeroCount == 0 && totalStates == 100000,
		NaNCount:             nanCount,
		InfCount:             infCount,
		DivZeroCount:         divZeroCount,
		ElapsedMs:            elapsedMs,
		UsPerState:           usPerState,
		Distribution:         dist,
		CRC32CHex:            FormatCRC32CHex(crc),
		SHA256Digest:         hex.EncodeToString(sum[:]),
		SampleVectors:        samples,
		VerifiedAt:           time.Now().UTC().Format(time.RFC3339Nano),
	}
}
