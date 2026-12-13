// Building blocks for VOLE-IHAT proofs.

#ifndef VOLE_MOLE_IHAT_CIRCUIT_HPP
#define VOLE_MOLE_IHAT_CIRCUIT_HPP

#include "vole_mole/ihat.hpp"
#include "vole_mole/uov.hpp"

#include "keccak/segmented.hpp"
#include "qs_bit.hpp"
#include "uov/circuit.hpp"
#include "uov/public_key.hpp"

#include "hash.hpp"        // from faest-arch-opt
#include "parameters.hpp"  // from faest-arch-opt
#include "polynomials.hpp" // from faest-arch-opt
#include "vector_com.hpp"  // from faest-arch-opt; NOLINT(misc-include-cleaner)

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <type_traits>

namespace vole_mole::ihat::detail {

// The VOLEitH parameter set of a VOLE-IHAT relation, registered with faest-arch-opt as the "one-way
// function" OWF. Same as faest::v3::faest_em_128_f or faest::v3::faest_em_128_s, except for the
// OWF.
template <faest::owf OWF>
using VoleithParamsEm128f =
    faest::parameter_set<faest::secpar::s128, /* TAU */ 17, OWF, faest::prg::aes_ctr,
                         faest::prg::aes_ctr, faest::leaf_hash::aes_ctr, /* W_GRIND */ 8,
                         {faest::bavc::one_tree, /* T_OPEN */ 105},
                         /* CRT_VOLE_MASKS */ true, /* HASH_INPUTS_V3 */ true>;

template <faest::owf OWF>
using VoleithParamsEm128s =
    faest::parameter_set<faest::secpar::s128, /* TAU */ 11, OWF, faest::prg::aes_ctr,
                         faest::prg::aes_ctr, faest::leaf_hash::aes_ctr, /* W_GRIND */ 7,
                         {faest::bavc::one_tree, /* T_OPEN */ 103},
                         /* CRT_VOLE_MASKS */ true, /* HASH_INPUTS_V3 */ true>;

template <faest::owf OWF>
using VoleithParams =
    std::conditional_t<EM128S, VoleithParamsEm128s<OWF>, VoleithParamsEm128f<OWF>>;

// Whether parameter set P matches the active FAEST-EM-128 variant (except for the OWF) and derives
// the CRT VOLE masks from the witness, which must start with a uniform secret of at least
// secpar_bytes bytes.
template <typename P> constexpr bool is_em128_variant() {
    using EM128_BASE =
        std::conditional_t<EM128S, faest::v3::faest_em_128_s, faest::v3::faest_em_128_f>;
    return std::is_same_v<typename P::bavc_t, EM128_BASE::bavc_t> &&
           P::tau_v == EM128_BASE::tau_v && P::delta_bits_v == EM128_BASE::delta_bits_v &&
           P::vole_prg_v == EM128_BASE::vole_prg_v && P::leaf_hash_v == EM128_BASE::leaf_hash_v &&
           P::use_crt_vole_masks == EM128_BASE::use_crt_vole_masks &&
           P::use_v3_hash_inputs == EM128_BASE::use_v3_hash_inputs &&
           P::use_grinding == EM128_BASE::use_grinding && P::CONSTS::REUSE_CRT_WITNESS &&
           P::CONSTS::CRT_LABEL_ROW_OFFSET == 0;
}

// Add bit constraints: Each of the first `num_bits` witness bits is a bit.
template <typename QS> void qs_add_bit_constraints(QS* qs, size_t num_bits) {
    for (size_t i = 0; i < num_bits; ++i) {
        vole_mole::detail::qs_add_bit_constraint(qs, qs->get_witness_bit(i));
    }
}

// Add output constraints: The first 8 * bytes.size() bits of the Keccak output `out` equal the
// public `bytes`. Adds one constraint (of degree OUTPUT_DEGREE) per bit.
template <typename QS>
void qs_add_output_constraints(
    QS* qs, const keccak::detail::QsState<QS, keccak::detail::OUTPUT_DEGREE>& out,
    std::span<const uint8_t> bytes) {
    for (size_t i = 0; i < 8 * bytes.size(); ++i) {
        qs->add_constraint(vole_mole::detail::qs_to_gfsecpar(
            out[i] + faest::poly1((bytes[i / 8] >> (i % 8)) & 1)));
    }
}

using AnchorSpan = std::span<const AnchorRef>;

// Binary-tree anchor selector: encodes the secret index i in [0, 64) in 6 witness bits inside
// 1 byte (saving 7 witness bytes), with 2 zero-padded upper bits constrained to 0.
static_assert(MAX_ANCHORS == 64);
constexpr size_t SELECTOR_BITS = 6;
constexpr size_t SELECTOR_BYTES = 1;

// Number of constraints added by qs_add_selector_constraints:
// 6 bit constraints + 2 zero-padding constraints + 1 degree-6 range constraint.
constexpr size_t SELECTOR_NUM_CONSTRAINTS = 8 + 1;

// Set the 6-bit binary selector for the Anchor at index i < MAX_ANCHORS.
inline void encode_selector(std::span<uint8_t, SELECTOR_BYTES> b, size_t i) {
    assert(i < MAX_ANCHORS);
    if (i >= MAX_ANCHORS) {
        throw std::out_of_range("VOLE-IHAT: anchor index out of range");
    }
    b[0] = static_cast<uint8_t>(i);
}

template <typename QS> using Selector = std::array<vole_mole::detail::qs_bit<QS, 6>, MAX_ANCHORS>;

template <typename QS, size_t d>
auto selector_expand_layer(
    const std::array<vole_mole::detail::qs_bit<QS, d>, (size_t{1} << d)>& prev,
    const vole_mole::detail::qs_bit<QS, 1>& xk) {
    using vole_mole::detail::qs_bit;
    using vole_mole::detail::qs_mul;
    constexpr size_t M = size_t{1} << d;
    std::array<qs_bit<QS, d + 1>, 2 * M> next;
    for (size_t u = 0; u < M; ++u) {
        const auto p1 = qs_mul<QS, d, 1>(prev[u], xk);
        const auto p0 = qs_bit<QS, d + 1>(prev[u]) + p1; // prev * (1 + xk)
        next[u] = p0;
        next[u | M] = p1;
    }
    return next;
}

// Add selector constraints for an Anchor Set of size n, where the 1-byte selector starts at
// witness byte `wit_off_b`, and return the 64 degree-6 Lagrange basis indicators L_u(x).
// The 9 constraints are, in order:
//
//   - x[k] is a bit for k in [6] (degree 2);
//   - x[6] = 0 and x[7] = 0 (zero-padding bits for non-malleability, degree 1);
//   - 1 + sum_{u=0}^{n-1} L_u(x) = 0 (range constraint, degree 6).
template <typename QS>
Selector<QS> qs_add_selector_constraints(QS* qs, size_t n, size_t wit_off_b) {
    using vole_mole::detail::qs_add_bit_constraint;
    using vole_mole::detail::qs_bit;
    using vole_mole::detail::qs_to_gfsecpar;

    std::array<qs_bit<QS, 1>, SELECTOR_BITS> x;
    for (size_t k = 0; k < SELECTOR_BITS; ++k) {
        x[k] = qs->get_witness_bit(8 * wit_off_b + k);
        qs_add_bit_constraint(qs, x[k]);
    }
    for (size_t k = SELECTOR_BITS; k < 8; ++k) {
        qs->add_constraint(qs_to_gfsecpar(qs->get_witness_bit(8 * wit_off_b + k)));
    }

    // Build all 64 Lagrange basis indicators L_u(x) of degree 6 in 62 qs_bit multiplications.
    const std::array<qs_bit<QS, 1>, 2> l1 = {x[0] + faest::poly1(1), x[0]};
    const auto l2 = selector_expand_layer<QS, 1>(l1, x[1]);
    const auto l3 = selector_expand_layer<QS, 2>(l2, x[2]);
    const auto l4 = selector_expand_layer<QS, 3>(l3, x[3]);
    const auto l5 = selector_expand_layer<QS, 4>(l4, x[4]);
    const auto l6 = selector_expand_layer<QS, 5>(l5, x[5]);

    // Range constraint: 1 + sum_{u < n} L_u(x) = 0 (degree 6 <= QS_DEGREE).
    qs_bit<QS, 6> rsum(faest::poly1(1), qs);
    for (size_t u = 0; u < n; ++u) {
        rsum += l6[u];
    }
    qs->add_constraint(qs_to_gfsecpar(rsum));
    return l6;
}

// Add the signature constraint: Q(s) equals the first M bytes of the Keccak output `out`, where
// Q = sum_u b[u] * P[u] is the public map of the selected Anchor and the preimage s is the N
// witness bytes starting at `wit_off_s`.
//
// Rather than comparing each of the M components, we compare a random linear combination l of them,
// with coefficients in GF(2^128) derived from `chal2`. l(Q(s)) is computed as
// sum_u b[u] * l(P[u](s)): each b[u] has degree 6 and each l(P[u](s)) has degree 2, so l(Q(s)) has
// degree 8. Each byte of `out` is combined into an element of the GF(256) subfield of GF(2^128).
template <typename QS, size_t CHALLENGE_BYTES>
void qs_add_signature_constraint(
    QS* qs, AnchorSpan anchors, const Selector<QS>& b, size_t wit_off_s,
    const keccak::detail::QsState<QS, keccak::detail::OUTPUT_DEGREE>& out,
    std::span<const uint8_t, CHALLENGE_BYTES> chal2, std::span<const uint8_t> dst) {
    using faest::poly1;
    using vole_mole::detail::qs_mul;
    using qs_1 = keccak::detail::qs_val<QS, 1>;
    using qs_2 = keccak::detail::qs_val<QS, 2>;
    using qs_8 = keccak::detail::qs_val<QS, 8>;
    using qs_out = keccak::detail::qs_val<QS, keccak::detail::OUTPUT_DEGREE>;
    static_assert(8 <= keccak::detail::OUTPUT_DEGREE);

    const uov::detail::Combination<QS> l(chal2, dst);
    std::array<qs_1, uov::N> s;
    for (size_t i = 0; i < uov::N; ++i) {
        s[i] = qs->load_witness_8_bits_and_combine(8 * (wit_off_s + i));
    }
    qs_8 lq(poly1(0), qs);
    for (size_t u = 0; u < anchors.size(); ++u) {
        const qs_2 lp = uov::detail::qs_eval_combined_public_map<QS>(anchors[u].get(), s, l);
        lq += qs_mul<QS, 6, 2>(b[u], lp);
    }

    qs_out lout(poly1(0), qs);
    for (size_t k = 0; k < uov::M; ++k) {
        lout += l.coeff(k) * keccak::detail::qs_byte(out, k);
    }
    qs->add_constraint(lout + keccak::detail::qs_lift<keccak::detail::OUTPUT_DEGREE>(lq));
}

// The instance of a redemption proof.
struct RedeemInstance {
    AnchorSpan anchors;
    Nullifier nf;
    Context ctx_iss;
    Context ctx_red;
    ChallengeDigest challenge_digest;
};

inline void hash_redeem_instance(faest::hash_state& hasher, const RedeemInstance& x) {
    static_assert(MAX_ANCHORS <= UINT32_MAX);
    const auto update_u32 = [&hasher](size_t v) {
        const auto u = static_cast<uint32_t>(v);
        const std::array<uint8_t, 4> bytes = {static_cast<uint8_t>(u), static_cast<uint8_t>(u >> 8),
                                              static_cast<uint8_t>(u >> 16),
                                              static_cast<uint8_t>(u >> 24)};
        hasher.update(bytes);
    };
    update_u32(MAX_ANCHORS);
    update_u32(x.anchors.size());
    for (const uov::PublicKey& pk : x.anchors) {
        hasher.update(uov::detail::PublicKeyAccess::digest(pk));
    }
    hasher.update(x.nf);
    hasher.update(x.ctx_iss);
    hasher.update(x.ctx_red);
    hasher.update(x.challenge_digest);
}

} // namespace vole_mole::ihat::detail

#endif
