#include <cassert>
#include <iomanip>
#include <iostream>

#include "triad_sdk.hpp"

int main() {
    using triad::ProductFace;
    using triad::RuleProfile;
    using triad::SekedKernel;
    using triad::SekedState;

    const SekedState expand_state{5, 1, 8, 5, 8};
    const auto ratios = SekedKernel::evaluate_ratios(expand_state);
    const auto dir_idx = SekedKernel::evaluate_directive(expand_state, RuleProfile::TriadRuntime);
    assert(dir_idx == TRIAD_DIRECTIVE_EXPAND);

    const auto frame = SekedKernel::encode_wire_frame(
        expand_state, RuleProfile::TriadRuntime, ProductFace::Spatial, 0.24, -0.11, 0.18, false
    );
    assert(frame[0] == 0x53 && frame[1] == 0x4b);

    const auto summary = SekedKernel::verify_100k_matrix(RuleProfile::TriadRuntime);
    assert(summary.total_states == 100000);
    assert(summary.zero_singularities == 1);

    std::cout << "SEKED directive=" << SekedKernel::directive_name(dir_idx)
              << " sigma=" << std::fixed << std::setprecision(4) << ratios.sigma
              << " matrix_states=" << summary.total_states
              << " crc32c=0x" << std::hex << std::uppercase << summary.crc32c
              << std::endl;
    return 0;
}
