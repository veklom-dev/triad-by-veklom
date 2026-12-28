//go:build cgo && triad_cgo

package triad

/*
#cgo CFLAGS: -I${SRCDIR}/../../include
#cgo windows LDFLAGS: -L${SRCDIR}/../../../lib -ltriad_core -lws2_32 -luserenv -lbcrypt -lntdll
#cgo linux LDFLAGS: -L${SRCDIR}/../../../lib -ltriad_core -lm -ldl -lpthread
#cgo darwin LDFLAGS: -L${SRCDIR}/../../../lib -ltriad_core -lm
#include "triad_core.h"
*/
import "C"

import (
	"fmt"
	"unsafe"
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
	return "rust-cgo"
}

func EvaluateRatios(st State) Ratios {
	cs := C.CSekedState{
		e: C.uint8_t(st.E),
		r: C.uint8_t(st.R),
		c: C.uint8_t(st.C),
		d: C.uint8_t(st.D),
		s: C.uint8_t(st.S),
	}
	r := C.seked_evaluate_ratios(cs)
	return Ratios{
		Sigma: float64(r.sigma),
		CI:    float64(r.ci),
		SI:    float64(r.si),
	}
}

func EvaluateDirective(st State, profile uint8) uint8 {
	cs := C.CSekedState{
		e: C.uint8_t(st.E),
		r: C.uint8_t(st.R),
		c: C.uint8_t(st.C),
		d: C.uint8_t(st.D),
		s: C.uint8_t(st.S),
	}
	return uint8(C.seked_evaluate_directive(cs, C.uint8_t(profile)))
}

func EncodeWireFrame(st State, profile, face uint8, dx, dy, dz float64, deadbandSuppressed bool) ([23]byte, error) {
	var out [23]byte
	cs := C.CSekedState{
		e: C.uint8_t(st.E),
		r: C.uint8_t(st.R),
		c: C.uint8_t(st.C),
		d: C.uint8_t(st.D),
		s: C.uint8_t(st.S),
	}
	var sup C.uint8_t
	if deadbandSuppressed {
		sup = 1
	}
	n := C.seked_encode_wire_frame(
		cs,
		C.uint8_t(profile),
		C.uint8_t(face),
		C.double(dx),
		C.double(dy),
		C.double(dz),
		sup,
		(*C.uint8_t)(unsafe.Pointer(&out[0])),
		C.size_t(len(out)),
	)
	if int(n) != 23 {
		return out, fmt.Errorf("libtriad_core seked_encode_wire_frame failed (rc=%d)", int(n))
	}
	return out, nil
}

func Run100KMatrixCheck(profile uint8) MatrixSummary {
	res := C.seked_run_100k_matrix_check(C.uint8_t(profile))
	return MatrixSummary{
		TotalStates:       uint32(res.total_states),
		NanCount:          uint32(res.nan_count),
		InfCount:          uint32(res.inf_count),
		DivZeroCount:      uint32(res.div_zero_count),
		CRC32C:            uint32(res.crc32c),
		ZeroSingularities: res.zero_singularities != 0,
	}
}
