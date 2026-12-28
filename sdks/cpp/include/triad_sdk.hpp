#pragma once

#include <array>
#include <cstdint>
#include <stdexcept>
#include <string_view>

#include "triad_core.h"

namespace triad {

enum class RuleProfile : std::uint8_t {
    SekedV1 = TRIAD_PROFILE_SEKED_V1,
    TriadRuntime = TRIAD_PROFILE_TRIAD_RUNTIME,
};

enum class ProductFace : std::uint8_t {
    Swarm = 0,
    Fintech = 1,
    Spatial = 2,
    Audit = 3,
    Ingest = 4,
};

struct SekedState {
    std::uint8_t e{0};
    std::uint8_t r{0};
    std::uint8_t c{0};
    std::uint8_t d{0};
    std::uint8_t s{0};

    [[nodiscard]] CSekedState to_c() const noexcept {
        return CSekedState{e, r, c, d, s};
    }
};

class SekedKernel {
public:
    [[nodiscard]] static CSekedRatios evaluate_ratios(SekedState st) noexcept {
        return ::seked_evaluate_ratios(st.to_c());
    }

    [[nodiscard]] static std::uint8_t evaluate_directive(
        SekedState st,
        RuleProfile profile = RuleProfile::TriadRuntime
    ) noexcept {
        return ::seked_evaluate_directive(st.to_c(), static_cast<std::uint8_t>(profile));
    }

    [[nodiscard]] static std::string_view directive_name(std::uint8_t idx) noexcept {
        static constexpr std::array<std::string_view, 9> kNames = {
            "HALT", "WAIT", "STABILIZE", "GRIND", "CLARIFY",
            "FORTIFY", "EXECUTE", "SCALE BACK", "EXPAND"
        };
        return idx < kNames.size() ? kNames[idx] : "UNKNOWN";
    }

    [[nodiscard]] static std::array<std::uint8_t, 23> encode_wire_frame(
        SekedState st,
        RuleProfile profile = RuleProfile::TriadRuntime,
        ProductFace face = ProductFace::Swarm,
        double dx_mm = 0.0,
        double dy_mm = 0.0,
        double dz_mm = 0.0,
        bool deadband_suppressed = false
    ) {
        std::array<std::uint8_t, 23> frame{};
        const auto written = ::seked_encode_wire_frame(
            st.to_c(),
            static_cast<std::uint8_t>(profile),
            static_cast<std::uint8_t>(face),
            dx_mm,
            dy_mm,
            dz_mm,
            deadband_suppressed ? 1 : 0,
            frame.data(),
            frame.size()
        );
        if (written != 23) {
            throw std::runtime_error("libtriad_core seked_encode_wire_frame failed");
        }
        return frame;
    }

    [[nodiscard]] static CSekedMatrixSummary verify_100k_matrix(
        RuleProfile profile = RuleProfile::TriadRuntime
    ) noexcept {
        return ::seked_run_100k_matrix_check(static_cast<std::uint8_t>(profile));
    }
};

} // namespace triad
