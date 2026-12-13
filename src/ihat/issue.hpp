// QuickSilver constraints for the issuance proof:
//
//   Instance: t (commitment), ctx_iss (issuance context)
//   Witness:  nf (nullifier), r (opening), ctx_red (redemption context)
//   Constraint: t = Com(nf, ctx_iss, ctx_red, r)
//
// Arithmetization: The commitment is evaluated as described in keccak/segmented.hpp, which adds
// 800 constraints of degree at most 9 for each of the two committed intermediate states. The
// output of the last segment is t, of which we only know 360 of 800 bits, so we add one constraint
// (of degree 8) per bit of t. The witness layout is as follows:
//
//     0 ..  16   r
//    16 ..  32   ctx_red
//    32 ..  56   nf
//    56 .. 156   s5, the state after 5 rounds
//   156 .. 256   s9, the state after 9 rounds
//
// Soundness of the proof requires proving each witness bit is in fact a bit; this adds an
// additional 2048 constraints of degree 2.
//
// We use the VOLE-in-the-Head parameters of FAEST-EM-128f v3.

#ifndef VOLE_MOLE_IHAT_ISSUE_HPP
#define VOLE_MOLE_IHAT_ISSUE_HPP

#include "vole_mole/ihat.hpp"
#include "vole_mole/uov.hpp"

#include "dst.hpp"
#include "ihat/circuit.hpp"
#include "ihat/commit.hpp"
#include "keccak/segmented.hpp"
#include "voleith.hpp"

#include "hash.hpp"       // from faest-arch-opt
#include "parameters.hpp" // from faest-arch-opt

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace vole_mole::ihat::detail {

using namespace vole_mole::detail;

constexpr size_t ISSUE_QS_DEGREE =
    std::max(keccak::detail::QS_DEGREE, size_t{2}); // bit constraints: 2
// The CRT VOLE commitment needs ISSUE_QS_DEGREE - 1 masks for QuickSilver and 4 for the VOLE check.
// faest-arch-opt supports at most 32 masks.
static_assert(ISSUE_QS_DEGREE - 1 + 4 <= 32, "faest-arch-opt supports at most 32 masks");

// Witness layout.
constexpr size_t WIT_OFF_R = 0;
constexpr size_t WIT_OFF_CTX_RED = WIT_OFF_R + R_BYTES;
constexpr size_t WIT_OFF_NF = WIT_OFF_CTX_RED + CTX_BYTES;
constexpr size_t WIT_OFF_STATES = WIT_OFF_NF + NF_BYTES;
constexpr size_t ISSUE_WITNESS_BYTES = WIT_OFF_STATES + keccak::detail::COMMITTED_STATES_BYTES;
constexpr size_t ISSUE_WITNESS_BITS = 8 * ISSUE_WITNESS_BYTES;

// Map of the index of each byte of the input of Com to its index in the witness.
// The opening, redemption context, and nullifier are secret.
constexpr keccak::detail::InputMap COM_TO_WIT = [] {
    keccak::detail::InputMap map;
    map.fill(-1);
    for (size_t i = 0; i < R_BYTES; ++i) {
        map[COM_OFF_R + i] = static_cast<int>(WIT_OFF_R + i);
    }
    for (size_t i = 0; i < CTX_BYTES; ++i) {
        map[COM_OFF_CTX_RED + i] = static_cast<int>(WIT_OFF_CTX_RED + i);
    }
    for (size_t i = 0; i < NF_BYTES; ++i) {
        map[COM_OFF_NF + i] = static_cast<int>(WIT_OFF_NF + i);
    }
    return map;
}();
static_assert(keccak::detail::input_map_is_valid(COM_TO_WIT, 0, WIT_OFF_STATES),
              "COM_TO_WIT is malformed");

constexpr size_t ISSUE_NUM_CONSTRAINTS =
    ISSUE_WITNESS_BITS                        // bit constraints
    + keccak::detail::NUM_SEGMENT_CONSTRAINTS // segment ends in a committed state
    + 8 * uov::M;                             // last segment ends in the commitment

// Compute the full witness, including the intermediate Keccak states.
inline std::array<uint8_t, ISSUE_WITNESS_BYTES> encode_issue_witness(const Nullifier& nf,
                                                                     const Context& ctx_iss,
                                                                     const Context& ctx_red,
                                                                     const Opening& r) {
    std::array<uint8_t, ISSUE_WITNESS_BYTES> w{};
    std::ranges::copy(r, w.begin() + WIT_OFF_R);
    std::ranges::copy(ctx_red, w.begin() + WIT_OFF_CTX_RED);
    std::ranges::copy(nf, w.begin() + WIT_OFF_NF);

    keccak::detail::encode_committed_states(
        std::span(w).subspan<WIT_OFF_STATES, keccak::detail::COMMITTED_STATES_BYTES>(),
        encode_com_state(nf, ctx_iss, ctx_red, r));
    return w;
}

// The VOLEitH parameter set for IssueRelation.
//
// faest-arch-opt describes the statement being proven through `faest::OWF_CONSTANTS<S, owf>`, from
// which it derives the witness length and the QuickSilver degree. We register the issuance relation
// as a new "one-way function" OWF_IHAT_ISSUE so that we can reuse the machinery unmodified.
//
// TODO(cjpatton) This is a bit hacky. Discuss with the faest-arch-opt authors whether/how to
// properly extract a generic VOLEitH implementation (that is wire compatible with FAEST).
constexpr faest::owf OWF_IHAT_ISSUE =
    static_cast<faest::owf>((0x4du << 8) | 0b10'0000 /* owf_flag_witness_bits_check */);
static_assert(faest::is_owf_with_witness_bits_check(OWF_IHAT_ISSUE));
static_assert(!faest::is_owf_with_aes_ecb(OWF_IHAT_ISSUE));
static_assert(!faest::is_owf_with_aes_em(OWF_IHAT_ISSUE));

} // namespace vole_mole::ihat::detail

// Must be declared outside of our namespace, since it specializes a template of faest-arch-opt.
template <>
struct faest::OWF_CONSTANTS<faest::secpar::s128, vole_mole::ihat::detail::OWF_IHAT_ISSUE> {
    constexpr static size_t WITNESS_BITS = vole_mole::ihat::detail::ISSUE_WITNESS_BITS;
    constexpr static size_t QS_DEGREE = vole_mole::ihat::detail::ISSUE_QS_DEGREE;
    // The witness starts with the opening of the commitment, which the Client never reveals.
    constexpr static bool REUSE_CRT_WITNESS = true;
    constexpr static bool valid = true;
};

namespace vole_mole::ihat::detail {

using IssueParams = VoleithParams<OWF_IHAT_ISSUE>;
static_assert(is_em128_variant<IssueParams>());
static_assert(WIT_OFF_R == 0 && R_BYTES >= IssueParams::secpar_bytes);

struct IssueRelation {
    using params = IssueParams;
    static constexpr bool USE_CIPHERPOW = RIVAIN_CIPHERPOW;

    struct instance {
        Commitment t;
        Context ctx_iss;
    };

    static constexpr size_t NUM_CONSTRAINTS = ISSUE_NUM_CONSTRAINTS;

    static constexpr size_t WITNESS_PREFIX_BYTES = ISSUE_WITNESS_BYTES;

    static constexpr std::span<const uint8_t> DST = IHAT_ISSUE_PROOF_DST;

    static void hash_instance(faest::hash_state& hasher, const instance& x) {
        hasher.update(x.t);
        hasher.update(x.ctx_iss);
    }

    template <typename QS>
    static void
    constraints(QS* qs, const instance& x,
                std::span<const uint8_t, params::CONSTS::QS::CHALLENGE_BYTES> /* chal2 */) {
        static_assert(QS::max_degree == ISSUE_QS_DEGREE);

        // Add bit constraints: Every witness bit is a bit.
        qs_add_bit_constraints(qs, ISSUE_WITNESS_BITS);

        // Add segment constraints: All but the last segment end in the expected intermediate state.
        const auto out = keccak::detail::qs_keccak(
            qs, keccak::detail::qs_input(qs, encode_com_state({}, x.ctx_iss, {}, {}), COM_TO_WIT),
            WIT_OFF_STATES, 8 * uov::M);

        // Add output constraint: The last segment ends in the commitment. (Only the bits of t are
        // computed in the last round.)
        qs_add_output_constraints(qs, out, x.t);
    }
};

static_assert(ISSUE_PROOF_BYTES == PROOF_BYTES<IssueRelation>,
              "ISSUE_PROOF_BYTES is out of sync with faest-arch-opt");

using IssueProof = std::span<uint8_t, ISSUE_PROOF_BYTES>;
using ConstIssueProof = std::span<const uint8_t, ISSUE_PROOF_BYTES>;

// Compute the issuance proof pf_iss that t = Com(nf, ctx_iss, ctx_red, r), where t and ctx_iss
// are public. rho is randomness for the VOLEitH prover.
//
// Throws std::bad_alloc if memory allocation fails and std::runtime_error if grinding fails (which
// happens with negligible probability).
inline void prove_issue_request(IssueProof pf_iss, const Commitment& t, const Nullifier& nf,
                                const Context& ctx_iss, const Context& ctx_red, const Opening& r,
                                const ProveSeed<IssueRelation>& rho) {
    const auto witness = encode_issue_witness(nf, ctx_iss, ctx_red, r);
    voleith_prove<IssueRelation>(pf_iss, witness, {t, ctx_iss}, rho);
}

// Verify the issuance proof pf_iss that t commits to ctx_iss.
inline bool verify_issue_proof(ConstIssueProof pf_iss, const Commitment& t,
                               const Context& ctx_iss) {
    return voleith_verify<IssueRelation>(pf_iss, {t, ctx_iss});
}

} // namespace vole_mole::ihat::detail

#endif
