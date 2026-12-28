//go:build !cgo || !triad_cgo

package triad

import (
	"strconv"

	"github.com/veklom/triadd/internal/seked"
)

type State struct {
	E uint8
	R uint8
	C uint8
	D uint8
	S uint8
}

type Ratios struct {
	Sigma float64
	CI    float64
	SI    float64
}

type MatrixSummary struct {
	TotalStates       uint32
	NanCount          uint32
	InfCount          uint32
	DivZeroCount      uint32
	CRC32C            uint32
	ZeroSingularities bool
}

func Backend() string {
	return "go-native"
}

func toProfile(p uint8) string {
	if p == 0 {
		return "seked_v1"
	}
	return "triad_runtime"
}

func toFace(f uint8) string {
	switch f {
	case 1:
		return "fintech"
	case 2:
		return "spatial"
	case 3:
		return "audit"
	case 4:
		return "ingest"
	default:
		return "swarm"
	}
}

func clampPrimitives(st State) seked.Primitives {
	clamp := func(v uint8) uint8 {
		if v > 9 {
			return 9
		}
		return v
	}
	return seked.Primitives{
		E: clamp(st.E),
		R: clamp(st.R),
		C: clamp(st.C),
		D: clamp(st.D),
		S: clamp(st.S),
	}
}

func EvaluateRatios(st State) Ratios {
	r := seked.ComputeRatios(clampPrimitives(st))
	return Ratios{Sigma: r.Sigma, CI: r.CI, SI: r.SI}
}

func EvaluateDirective(st State, profile uint8) uint8 {
	p := clampPrimitives(st)
	r := seked.ComputeRatios(p)
	_, idx := seked.EvaluateDirective(p, r, toProfile(profile))
	return uint8(idx)
}

func EncodeWireFrame(st State, profile, face uint8, dx, dy, dz float64, deadbandSuppressed bool) ([23]byte, error) {
	p := clampPrimitives(st)
	prof := toProfile(profile)
	r := seked.ComputeRatios(p)
	_, dirIdx := seked.EvaluateDirective(p, r, prof)
	raw, _ := seked.EncodeWireFrame(p, r, dirIdx, prof, toFace(face), seked.DeltaMm{
		DX:                 dx,
		DY:                 dy,
		DZ:                 dz,
		DeadbandSuppressed: deadbandSuppressed,
	})
	return raw, nil
}

func Run100KMatrixCheck(profile uint8) MatrixSummary {
	rep := seked.Verify100kMatrix(toProfile(profile))
	crc, _ := strconv.ParseUint(rep.CRC32CHex, 16, 32)
	return MatrixSummary{
		TotalStates:       uint32(rep.TotalStatesEvaluated),
		NanCount:          uint32(rep.NaNCount),
		InfCount:          uint32(rep.InfCount),
		DivZeroCount:      uint32(rep.DivZeroCount),
		CRC32C:            uint32(crc),
		ZeroSingularities: rep.ZeroSingularities,
	}
}
