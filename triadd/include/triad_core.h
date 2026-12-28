#ifndef TRIAD_CORE_H
#define TRIAD_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct CSekedState {
    uint8_t e;
    uint8_t r;
    uint8_t c;
    uint8_t d;
    uint8_t s;
} CSekedState;

typedef struct CSekedRatios {
    double sigma;
    double ci;
    double si;
} CSekedRatios;

typedef struct CSekedMatrixSummary {
    uint32_t total_states;
    uint32_t nan_count;
    uint32_t inf_count;
    uint32_t div_zero_count;
    uint32_t crc32c;
    uint8_t zero_singularities;
} CSekedMatrixSummary;

/* Profile constants */
#define TRIAD_PROFILE_SEKED_V1      ((uint8_t)0)
#define TRIAD_PROFILE_TRIAD_RUNTIME ((uint8_t)1)

/* Directive indices */
#define TRIAD_DIRECTIVE_HALT       ((uint8_t)0)
#define TRIAD_DIRECTIVE_WAIT       ((uint8_t)1)
#define TRIAD_DIRECTIVE_STABILIZE  ((uint8_t)2)
#define TRIAD_DIRECTIVE_GRIND      ((uint8_t)3)
#define TRIAD_DIRECTIVE_CLARIFY    ((uint8_t)4)
#define TRIAD_DIRECTIVE_FORTIFY    ((uint8_t)5)
#define TRIAD_DIRECTIVE_EXECUTE    ((uint8_t)6)
#define TRIAD_DIRECTIVE_SCALE_BACK ((uint8_t)7)
#define TRIAD_DIRECTIVE_EXPAND     ((uint8_t)8)

CSekedRatios seked_evaluate_ratios(CSekedState state);
uint8_t seked_evaluate_directive(CSekedState state, uint8_t profile);
int32_t seked_encode_wire_frame(
    CSekedState state,
    uint8_t profile,
    uint8_t face,
    double dx_mm,
    double dy_mm,
    double dz_mm,
    uint8_t deadband_suppressed,
    uint8_t *out_buf,
    size_t out_len
);
typedef struct CRcpt1330Verdict {
    uint8_t decision; /* 0 = ALLOW, 1 = BLOCK, 2 = ESCALATE */
    uint32_t violation_bitmask;
} CRcpt1330Verdict;

CSekedMatrixSummary seked_run_100k_matrix_check(uint8_t profile);
CRcpt1330Verdict rcpt1330_evaluate_lut(
    double cache_miss_rate,
    double page_fault_count,
    uint8_t producer_heartbeat_timeout
);

#ifdef __cplusplus
}
#endif

#endif /* TRIAD_CORE_H */
