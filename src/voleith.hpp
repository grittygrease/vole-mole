// The VOLE-in-the-Head proof system of FAEST v3. This implementation replaces the one-way function
// constraints with an arbitrary relation consisting of an instance (analogous to the FAEST public
// key), a witness (FAEST secret key), and a set of constraints. The proof itself is wire compatible
// with FAEST, except for the CRT VOLE masks (see below). Additional features:
//
// 1. Delayed instance binding: Proof generation has two steps: VOLE generation, followed by a
//    commit-and-prove step. In FAEST, the instance is bound at VOLE generation. In other
//    applications, like PomFRIT, the instance may not be known until the second step.
//
// 2. Partial witness binding: The prover provides a prefix of the witness to VOLE generation and
//    the rest to the commit-and-prove step. The prefix is hashed into the prover's seed, and its
//    correction is written to the proof, committing the prover to it.
//
// 3. Challenge binders: The application may provide additional data to bind at each step of proof
//    generation.
//
// 4. Challenge-dependent constraints: The relation's constraints are given the
//    challenge chal2, which is derived after the prover is committed to the entire witness. The
//    relation may use it to derive public randomness, e.g., to replace a set of constraints by a
//    random linear combination of them.
//
// CRT VOLE masks: FAEST v3 derives them from the first lambda witness bits, which lets a verifier
// check a guess for those bits. Our patched faest-arch-opt uses separate VOLE rows instead, unless
// OWF_CONSTANTS::REUSE_CRT_WITNESS is set. Separate rows add 256 bytes per proof, and break
// compatibility with FAEST signatures. FAEST's own parameter sets, VOLE-IHAT, and VOLE-ACT set
// the flag: their witnesses start with a uniform secret (the key, or commitment randomness r).
//
// This code was adapted from faest-arch-opt, which is distributed under the following license:
//
//   Copyright (c) 2023 FAEST Team
//
//   Permission is hereby granted, free of charge, to any person obtaining a copy of
//   this software and associated documentation files (the "Software"), to deal in
//   the Software without restriction, including without limitation the rights to
//   use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
//   of the Software, and to permit persons to whom the Software is furnished to do
//   so, subject to the following conditions:
//
//   The above copyright notice and this permission notice shall be included in all
//   copies or substantial portions of the Software.
//
//   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
//   IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
//   FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
//   AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
//   LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
//   OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
//   SOFTWARE.

#ifndef VOLE_MOLE_VOLEITH_HPP
#define VOLE_MOLE_VOLEITH_HPP

#include "ct.hpp"

#include "aes.hpp"            // from faest-arch-opt
#include "aes_defs.hpp"       // from faest-arch-opt
#include "block.hpp"          // from faest-arch-opt
#include "faest_sig.hpp"      // from faest-arch-opt
#include "hash.hpp"           // from faest-arch-opt
#include "kos_vole_check.hpp" // from faest-arch-opt
#include "parameters.hpp"     // from faest-arch-opt
#include "quicksilver.hpp"    // from faest-arch-opt
#include "util.hpp"           // from faest-arch-opt
#include "vole_commit.hpp"    // from faest-arch-opt
// faest-arch-opt only instantiates these templates for its own parameter sets, so we include the
// implementations to instantiate them for ours.
#include "small_vole.inc"  // from faest-arch-opt; NOLINT(misc-include-cleaner)
#include "vole_commit.inc" // from faest-arch-opt

#include <algorithm>
#include <array>
#include <cassert>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <new>
#include <optional>
#include <span>
#include <stdexcept>
#include <string_view>
#include <type_traits>
#include <utility>

namespace vole_mole::detail {

template <typename Relation> struct relation_use_cipherpow : std::false_type {};
template <typename Relation>
    requires requires {
        { Relation::USE_CIPHERPOW } -> std::convertible_to<bool>;
    }
struct relation_use_cipherpow<Relation> : std::bool_constant<Relation::USE_CIPHERPOW> {};

template <typename Relation>
inline constexpr bool USE_CIPHERPOW = relation_use_cipherpow<Relation>::value;

// Rivain (ePrint 2026/1625, Fig. 2 & Sec. 5.2, Configuration 2) two-call AES-128 CipherPoW:
// - VOLEitH PRG/BAVC/leaf-hash AES calls clear bit 0 of byte 4 of `iv` (untouched add32 lane 1),
//   leaving plaintext selector bit 0 on all proof-side PRG calls.
// - CipherPoW sets key-selector bits (k0[0] &= ~1, k1[0] |= 1; kappa = 127), sets plaintext
//   selector bit 1 on both branches (p0[4] |= 1, p1[4] |= 1; theta = 95, ell = 32 counter bits),
//   checks [c0 ^ c1]_{z} == 0 (z = (128 - delta_bits) + 3: 11 bits on 128f, 10 on 128s), and
//   hashes BOTH ciphertexts (c0 || c1) into H1 with domain separator 0x0b on the H_2^3 digest.
inline std::array<uint8_t, 32> rivain_h2_digest(std::span<const uint8_t> chal2,
                                                std::span<const uint8_t> qs_check,
                                                std::span<const uint8_t> qs_proof) {
    std::array<uint8_t, 32> h2_digest{};
    faest::hash_state h2;
    h2.init(faest::secpar::s128);
    h2.update(chal2);
    h2.update(qs_check);
    h2.update(qs_proof);
    h2.update_byte(8 + 3); // domain separator for H_2^3 (0x0b)
    h2.finalize(h2_digest.data(), h2_digest.size());
    return h2_digest;
}

inline void rivain_derive_keys_prefixes(std::span<const uint8_t, 32> h2_digest, faest::block128& k0,
                                        faest::block128& k1, std::array<uint8_t, 16>& p0,
                                        std::array<uint8_t, 16>& p1) {
    constexpr std::string_view DOM0 = "MOLE-Rivain-CipherPoW-H0";
    std::array<uint8_t, 64> buf{};
    ScopedZero wipe_buf(buf);
    faest::hash_state hs;
    hs.init(faest::secpar::s128);
    hs.update(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(DOM0.data()), DOM0.size()));
    hs.update(h2_digest);
    hs.finalize(buf.data(), buf.size());
    // Key-selector domain bits (Fig. 2, kappa = 127): k0 || 0 and k1 || 1.
    buf[0] &= 0xfeu;
    buf[16] |= 0x01u;
    memcpy(&k0, buf.data(), 16);
    memcpy(&k1, buf.data() + 16, 16);
    memcpy(p0.data(), buf.data() + 32, 16);
    memcpy(p1.data(), buf.data() + 48, 16);
    // Reserve bytes 0..3 for 32-bit counter (ell = 32) and set plaintext selector bit 1
    // at bit 0 of byte 4 (theta = 95 prefix bits), disjoint from VOLEitH iv (bit 0 of byte 4 = 0).
    p0[0] = p0[1] = p0[2] = p0[3] = 0;
    p0[4] |= 0x01u;
    p1[0] = p1[1] = p1[2] = p1[3] = 0;
    p1[4] |= 0x01u;
}

template <size_t DELTA_BITS>
inline void rivain_h1_delta(std::span<const uint8_t, 32> h2_digest, uint32_t ctr,
                            std::span<const uint8_t, 16> c0, std::span<const uint8_t, 16> c1,
                            std::span<uint8_t, 16> delta_out) {
    static_assert(DELTA_BITS > 64 && DELTA_BITS <= 128, "DELTA_BITS must be in (64, 128]");
    constexpr size_t ZERO_BITS = 128 - DELTA_BITS;
    static_assert(ZERO_BITS < 64, "zero_bits must be strictly less than 64");

    constexpr std::string_view DOM1 = "MOLE-Rivain-CipherPoW-H1";
    std::array<uint8_t, 4> ctr_le = {static_cast<uint8_t>(ctr), static_cast<uint8_t>(ctr >> 8),
                                     static_cast<uint8_t>(ctr >> 16),
                                     static_cast<uint8_t>(ctr >> 24)};
    ScopedZero wipe_ctr(ctr_le);
    faest::hash_state hs;
    hs.init(faest::secpar::s128);
    hs.update(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(DOM1.data()), DOM1.size()));
    hs.update(h2_digest);
    hs.update(ctr_le);
    hs.update(c0);
    hs.update(c1);
    hs.finalize(delta_out.data(), delta_out.size());
    // Clear trailing (128 - DELTA_BITS) bits to satisfy faest_signature::check_format().
    if constexpr (ZERO_BITS > 0) {
        uint64_t hi = 0;
        for (size_t j = 0; j < 8; ++j) {
            hi |= uint64_t{delta_out[8 + j]} << (8 * j);
        }
        hi &= (uint64_t{1} << (64 - ZERO_BITS)) - 1;
        for (size_t j = 0; j < 8; ++j) {
            delta_out[8 + j] = static_cast<uint8_t>(hi >> (8 * j));
        }
    }
}

template <typename BAVC>
bool rivain_grind_and_open(const faest::block_secpar<BAVC::secpar_v>* __restrict__ forest,
                           const unsigned char* __restrict__ hashed_leaves,
                           uint8_t* __restrict__ delta_out, uint8_t* __restrict__ opening,
                           std::span<const uint8_t, 32> h2_digest, uint32_t* counter_out) {
    static_assert(BAVC::secpar_v == faest::secpar::s128,
                  "Rivain AES-128 CipherPoW requires secpar::s128");
    static_assert(
        BAVC::delta_bits_v == 120 || BAVC::delta_bits_v == 121,
        "Rivain CipherPoW expects FAEST-EM-128f (delta_bits=120) or 128s (delta_bits=121)");
    constexpr size_t ZERO_BITS = (128 - BAVC::delta_bits_v) + 3; // 11 (128f) or 10 (128s)
    static_assert(ZERO_BITS >= 1 && ZERO_BITS <= 16, "ZERO_BITS must fit in 16-bit mask");

    faest::block128 k0{}, k1{};
    std::array<uint8_t, 16> p0{}, p1{};
    faest::aes_round_keys<faest::secpar::s128> rk0{}, rk1{};
    std::array<faest::block128, 8> b0{}, b1{};
    std::array<uint8_t, 16> x0{}, x1{}, y{}, c0{}, c1{}, delta{};
    std::array<uint8_t, BAVC::delta_bits_v> delta_bytes{};
    ScopedZero wipe_k0(k0);
    ScopedZero wipe_k1(k1);
    ScopedZero wipe_p0(p0);
    ScopedZero wipe_p1(p1);
    ScopedZero wipe_rk0(rk0);
    ScopedZero wipe_rk1(rk1);
    ScopedZero wipe_b0(b0);
    ScopedZero wipe_b1(b1);
    ScopedZero wipe_x0(x0);
    ScopedZero wipe_x1(x1);
    ScopedZero wipe_y(y);
    ScopedZero wipe_c0(c0);
    ScopedZero wipe_c1(c1);
    ScopedZero wipe_delta(delta);
    ScopedZero wipe_delta_bytes(delta_bytes);

    rivain_derive_keys_prefixes(h2_digest, k0, k1, p0, p1);
    faest::aes_keygen<faest::secpar::s128>(&rk0, k0);
    faest::aes_keygen<faest::secpar::s128>(&rk1, k1);

    constexpr uint32_t MASK = (uint32_t{1} << ZERO_BITS) - 1;
    uint32_t ctr = 0;
    for (;;) {
        for (size_t j = 0; j < 8; ++j) {
            const uint32_t c = ctr + static_cast<uint32_t>(j);
            x0 = p0;
            x1 = p1;
            x0[0] = x1[0] = static_cast<uint8_t>(c);
            x0[1] = x1[1] = static_cast<uint8_t>(c >> 8);
            x0[2] = x1[2] = static_cast<uint8_t>(c >> 16);
            x0[3] = x1[3] = static_cast<uint8_t>(c >> 24);
            memcpy(&b0[j], x0.data(), 16);
            memcpy(&b1[j], x1.data(), 16);
        }
        faest::aes_ecb<faest::secpar::s128, 1, 8>(&rk0, b0.data());
        faest::aes_ecb<faest::secpar::s128, 1, 8>(&rk1, b1.data());
        for (size_t j = 0; j < 8; ++j) {
            const faest::block128 yblk = b0[j] ^ b1[j];
            memcpy(y.data(), &yblk, 16);
            const uint32_t low = uint32_t{y[0]} | (uint32_t{y[1]} << 8);
            if ((low & MASK) != 0) {
                continue;
            }
            memcpy(c0.data(), &b0[j], 16);
            memcpy(c1.data(), &b1[j], 16);
            const uint32_t cand_ctr = ctr + static_cast<uint32_t>(j);
            rivain_h1_delta<BAVC::delta_bits_v>(h2_digest, cand_ctr, c0, c1, delta);
            faest::expand_bits_to_bytes(delta_bytes.data(), BAVC::delta_bits_v, delta.data());
            if (BAVC::open(forest, hashed_leaves, delta_bytes.data(), opening)) {
                *counter_out = cand_ctr;
                memcpy(delta_out, delta.data(), 16);
                return true;
            }
        }
        if (ctr > UINT32_MAX - 8) {
            return false;
        }
        ctr += 8;
    }
}

template <typename BAVC>
bool rivain_verify_pow_and_delta(std::span<const uint8_t, 32> h2_digest,
                                 std::span<const uint8_t, 4> ctr_bytes,
                                 std::span<const uint8_t, 16> delta_in) {
    static_assert(BAVC::secpar_v == faest::secpar::s128,
                  "Rivain AES-128 CipherPoW requires secpar::s128");
    static_assert(
        BAVC::delta_bits_v == 120 || BAVC::delta_bits_v == 121,
        "Rivain CipherPoW expects FAEST-EM-128f (delta_bits=120) or 128s (delta_bits=121)");
    constexpr size_t ZERO_BITS = (128 - BAVC::delta_bits_v) + 3; // 11 (128f) or 10 (128s)
    static_assert(ZERO_BITS >= 1 && ZERO_BITS <= 16, "ZERO_BITS must fit in 16-bit mask");

    faest::block128 k0{}, k1{}, b0{}, b1{};
    std::array<uint8_t, 16> p0{}, p1{}, y{}, c0{}, c1{}, delta_check{};
    faest::aes_round_keys<faest::secpar::s128> rk0{}, rk1{};
    ScopedZero wipe_k0(k0);
    ScopedZero wipe_k1(k1);
    ScopedZero wipe_b0(b0);
    ScopedZero wipe_b1(b1);
    ScopedZero wipe_p0(p0);
    ScopedZero wipe_p1(p1);
    ScopedZero wipe_y(y);
    ScopedZero wipe_c0(c0);
    ScopedZero wipe_c1(c1);
    ScopedZero wipe_delta_check(delta_check);
    ScopedZero wipe_rk0(rk0);
    ScopedZero wipe_rk1(rk1);

    rivain_derive_keys_prefixes(h2_digest, k0, k1, p0, p1);
    faest::aes_keygen<faest::secpar::s128>(&rk0, k0);
    faest::aes_keygen<faest::secpar::s128>(&rk1, k1);
    const uint32_t ctr = uint32_t{ctr_bytes[0]} | (uint32_t{ctr_bytes[1]} << 8) |
                         (uint32_t{ctr_bytes[2]} << 16) | (uint32_t{ctr_bytes[3]} << 24);
    for (size_t i = 0; i < 4; ++i) {
        p0[i] = p1[i] = ctr_bytes[i];
    }
    memcpy(&b0, p0.data(), 16);
    memcpy(&b1, p1.data(), 16);
    faest::aes_ecb<faest::secpar::s128, 1, 1>(&rk0, &b0);
    faest::aes_ecb<faest::secpar::s128, 1, 1>(&rk1, &b1);
    const faest::block128 yblk = b0 ^ b1;
    memcpy(y.data(), &yblk, 16);
    memcpy(c0.data(), &b0, 16);
    memcpy(c1.data(), &b1, 16);
    constexpr uint32_t MASK = (uint32_t{1} << ZERO_BITS) - 1;
    if (((uint32_t{y[0]} | (uint32_t{y[1]} << 8)) & MASK) != 0) {
        return false;
    }
    rivain_h1_delta<BAVC::delta_bits_v>(h2_digest, ctr, c0, c1, delta_check);
    return memcmp(delta_in.data(), delta_check.data(), 16) == 0;
}

template <typename Relation> using relation_params = typename Relation::params;

// Size of the prover randomness.
template <typename Relation>
constexpr size_t PROVE_SEED_BYTES = relation_params<Relation>::secpar_bytes;
template <typename Relation> using ProveSeed = std::array<uint8_t, PROVE_SEED_BYTES<Relation>>;

// Size of a proof in bytes.
template <typename Relation>
constexpr size_t PROOF_BYTES = faest::FAEST_SIGNATURE_BYTES<relation_params<Relation>>;

// Size of the witness in bytes.
template <typename Relation>
constexpr size_t WITNESS_BYTES = relation_params<Relation>::OWF_CONSTS::WITNESS_BITS / 8;

template <typename Relation> using proof_span = std::span<uint8_t, PROOF_BYTES<Relation>>;
template <typename Relation>
using const_proof_span = std::span<const uint8_t, PROOF_BYTES<Relation>>;
template <typename Relation> using witness_span = std::span<const uint8_t, WITNESS_BYTES<Relation>>;

// Size of the prefix of the witness provided to VOLE generation.
template <typename Relation> constexpr size_t WITNESS_PREFIX_BYTES = Relation::WITNESS_PREFIX_BYTES;
template <typename Relation>
using witness_prefix_span = std::span<const uint8_t, WITNESS_PREFIX_BYTES<Relation>>;

// Size of the rest of the witness, provided to the commit-and-prove step.
template <typename Relation>
constexpr size_t WITNESS_SUFFIX_BYTES = WITNESS_BYTES<Relation> - WITNESS_PREFIX_BYTES<Relation>;
template <typename Relation>
using witness_suffix_span = std::span<const uint8_t, WITNESS_SUFFIX_BYTES<Relation>>;

// mu <- H_2^0(instance || dst)
//
// This is analogous to mu <- H_2^0(pk || msg) in FAEST, with an added domain separator that
// identifies the relation being proven. Subsequent H invocations are bound to the domain separator
// via mu.
//
// TODO(cjpatton) Propose adding domain separation between FAEST and generic VOLEitH use cases.
template <typename Relation>
faest::block_2secpar<relation_params<Relation>::secpar_v>
hash_mu(const typename Relation::instance* instance) {
    constexpr auto S = relation_params<Relation>::secpar_v;
    faest::block_2secpar<S> mu;
    faest::hash_state hasher;
    hasher.init(S);
    if (instance) {
        Relation::hash_instance(hasher, *instance);
    }
    hasher.update(Relation::DST);
    const uint8_t domain_separator = instance ? 0 : 4;
    hasher.update_byte(8 + domain_separator); // domain separator for H_2^0 or H_2^4
    hasher.finalize(&mu, sizeof(mu));
    return mu;
}

template <typename Relation> struct PendingProof {
    std::array<uint8_t, relation_params<Relation>::CONSTS::VOLE_CHECK::CHALLENGE_BYTES> chal1;
    faest::hash_state chal2_hasher;
    faest::vole_commit_data<relation_params<Relation>, false> vole_com_data;
    bool delayed_instance;
    std::array<uint8_t, WITNESS_BYTES<Relation>> witness; // the prefix, then the suffix in step 2
};

// The VOLE generation step. If instance is given, then it's bound to the proof at this step, as in
// FAEST. Otherwise, if instance == nullptr, then it's bound in the commit-and-prove step, as in
// PomFRIT. witness_prefix is the prefix of the witness; the suffix is passed to the second step.
// The caller also provides an optional chal1_binder, which is bound to the proof such that the
// verifier must agree on the value.
//
// The fields of the proof written by this step are the vole commitment, the VOLE check proof,
// iv_pre, and the correction of the witness prefix.
//
// Returns the prover state to be consumed by the next step, voleith_prove_commit.
//
// Throws std::bad_alloc if memory allocation fails. Exceptions thrown by Relation::hash_instance
// are propagated.
//
// TODO(cjpatton) Propose adding the `chal1_binder` to the FAEST spec. It would probably make sense
// to length prefix it so it can have arbitrary length. (Likewise for `chal2_binder`).
template <typename Relation, bool CipherPoW = USE_CIPHERPOW<Relation>>
PendingProof<Relation>
voleith_vole_gen(proof_span<Relation> proof_bytes, const typename Relation::instance* instance,
                 witness_prefix_span<Relation> witness_prefix, const ProveSeed<Relation>& rho,
                 std::span<const uint8_t> chal1_binder = {}) {
    using namespace faest;
    using P = relation_params<Relation>;
    using CP = P::CONSTS;
    constexpr auto S = P::secpar_v;
    static_assert(P::use_crt_vole_masks && P::use_grinding && P::use_v3_hash_inputs,
                  "only the FAEST v3 code path is implemented");

    const mutable_faest_signature<P> proof = proof_bytes.data();

    const bool delayed_instance = (instance == nullptr);

    hash_state hasher;

    const auto mu = hash_mu<Relation>(instance);

    // (r, iv^pre) <- H_3(witness_prefix || mu || rho)
    block_secpar<S> seed;
    block128 iv_pre;
    {
        std::array<uint8_t, sizeof(seed) + sizeof(iv_pre)> seed_iv_pre;
        hasher.init(S);
        static_assert(0 < WITNESS_PREFIX_BYTES<Relation> &&
                      WITNESS_PREFIX_BYTES<Relation> <= WITNESS_BYTES<Relation>);
        hasher.update(witness_prefix);
        hasher.update(&mu, sizeof(mu));
        hasher.update(rho);
        hasher.update_byte(3); // domain separator for H_3
        hasher.finalize(seed_iv_pre.data(), sizeof(seed_iv_pre));
        memcpy(&seed, seed_iv_pre.data(), sizeof(seed));
        memcpy(&iv_pre, &seed_iv_pre[sizeof(seed)], sizeof(iv_pre));
    }

    memcpy(proof.iv_pre().data(), &iv_pre, sizeof(iv_pre));

    // iv <- H_4(iv^pre || mu)
    block128 iv;
    hasher.init(S);
    hasher.update(&iv_pre, sizeof(iv_pre));
    hasher.update(&mu, sizeof(mu));
    hasher.update_byte(4); // domain separator for H_4
    hasher.finalize(&iv, sizeof(iv));
    if constexpr (CipherPoW) {
        static_assert(!is_owf_with_aes_ecb(P::owf_v) && !is_owf_with_aes_em(P::owf_v),
                      "Rivain CipherPoW requires a non-AES OWF parameter set");
        // Rivain Configuration 2 plaintext domain separation: clear bit 0 of byte 4
        // (untouched add32 lane 1) on all VOLEitH PRG/BAVC/leaf-hash AES calls.
        std::array<uint8_t, sizeof(iv)> iv_b{};
        ScopedZero wipe_iv(iv_b);
        memcpy(iv_b.data(), &iv, sizeof(iv));
        iv_b[4] &= 0xfeu;
        memcpy(&iv, iv_b.data(), sizeof(iv));
    }

    auto allocated_vole_com_data = vole_commit_data<P, false>::alloc();
    if (!allocated_vole_com_data) {
        throw std::bad_alloc();
    }
    auto& vole_com_data = *allocated_vole_com_data;

    std::array<uint8_t, CP::VOLE_COMMIT_CHECK_SIZE> vole_commit_check;
    crt_vole_commit<P>(seed, iv, vole_com_data, proof.vole_commitment_corrections(),
                       vole_commit_check, proof.vole_commitment_cmult());

    // chal1 <- H_2^1(mu || com || c_1 || ... || c_\tau-1 || c_mult || iv_pre || chal1_binder)
    std::array<uint8_t, CP::VOLE_CHECK::CHALLENGE_BYTES> chal1;
    hasher.init(S);
    hasher.update(&mu, sizeof(mu));
    hasher.update(vole_commit_check);
    hasher.update(proof.vole_commitment_corrections());
    hasher.update(proof.vole_commitment_cmult());
    hasher.update(&iv_pre, sizeof(iv_pre));
    hasher.update(chal1_binder);
    hasher.update_byte(8 + 1); // domain separator for H_2^1
    hasher.finalize(chal1);

    // Begin chal2 <- H_2^2(chal1 || \tilde{u} || h_V || [mu] || chal2_binder || d).
    // The optional delayed-instance hash mu, chal2_binder, and d are hashed in the next step.
    hash_state chal2_hasher;
    chal2_hasher.init(S);
    chal2_hasher.update(chal1);
    kos_vole_check_sender<P>(
        vole_com_data.u_bytes().template subspan<0, CP::VOLE_CORRECTION_BYTES>(),
        vole_com_data.v().template subspan<0, CP::VOLE_CORRECTION_ROWS>(), vole_com_data.u_mask(),
        vole_com_data.v_mask(), chal1, proof.vole_check_proof(), chal2_hasher);

    // d = u + w: compute corrections for the witness prefix.
    const auto u = vole_com_data.u_bytes();
    const auto correction = proof.correction();
    for (size_t i = 0; i < witness_prefix.size(); ++i) {
        correction[i] = u[i] ^ witness_prefix[i];
    }

    PendingProof<Relation> pending{
        chal1, chal2_hasher, std::move(vole_com_data), delayed_instance, {}};
    std::ranges::copy(witness_prefix, pending.witness.begin());
    return pending;
}

// The commit-and-prove step. Writes the completed proof to the buffer. witness_suffix is the suffix
// of the witness; the prefix was passed in the first step. The caller also provides an optional
// chal2_binder, which is bound to the proof such that the verifier must agree on the value.
//
// Throws std::bad_alloc if memory allocation fails and std::runtime_error if grinding fails (which
// happens with negligible probability). Exceptions thrown by Relation::hash_instance or
// Relation::constraints are propagated. If this throws, the contents of proof_bytes are
// unspecified.
template <typename Relation, bool CipherPoW = USE_CIPHERPOW<Relation>>
void voleith_prove_commit(proof_span<Relation> proof_bytes,
                          const typename Relation::instance& instance,
                          witness_suffix_span<Relation> witness_suffix,
                          PendingProof<Relation> pending,
                          std::span<const uint8_t> chal2_binder = {}) {
    using namespace faest;
    using P = relation_params<Relation>;
    using CP = P::CONSTS;
    using OC = P::OWF_CONSTS;
    constexpr auto S = P::secpar_v;
    static_assert(P::use_crt_vole_masks && P::use_grinding && P::use_v3_hash_inputs,
                  "only the FAEST v3 code path is implemented");

    auto& [chal1, hasher, vole_com_data, delayed_instance, witness] = pending;
    const mutable_faest_signature<P> proof = proof_bytes.data();
    std::ranges::copy(witness_suffix, witness.begin() + WITNESS_PREFIX_BYTES<Relation>);

    // Finish chal2 <- H_2^2(chal1 || \tilde{u} || h_V || [mu] || chal2_binder || d),
    // where mu is included only for delayed instance binding.
    std::array<uint8_t, CP::QS::CHALLENGE_BYTES> chal2;
    if (delayed_instance) {
        const auto mu = hash_mu<Relation>(&instance);
        hasher.update(&mu, sizeof(mu));
    }
    hasher.update(chal2_binder);

    // d = u + w: compute corrections for the witness suffix.
    const auto u = vole_com_data.u_bytes();
    const auto correction = proof.correction();
    static_assert(correction.size() == WITNESS_BYTES<Relation>);
    for (size_t i = WITNESS_PREFIX_BYTES<Relation>; i < correction.size(); ++i) {
        correction[i] = u[i] ^ witness[i];
    }
    hasher.update(correction);
    hasher.update_byte(8 + 2); // domain separator for H_2^2
    hasher.finalize(chal2);

    // QuickSilver: With CRT VOLECommit, the VOLE tags v for the witness bits are the first
    // WITNESS_BITS entries of v, and the masks are separate.
    quicksilver_state<S, false, OC::QS_DEGREE> qs(witness.data(), vole_com_data.v().data(),
                                                  Relation::NUM_CONSTRAINTS, chal2.data());
    Relation::constraints(&qs, instance, std::span<const uint8_t, CP::QS::CHALLENGE_BYTES>(chal2));

    std::array<uint8_t, CP::QS::CHECK_BYTES> qs_check;
    qs.prove(vole_com_data.u_mask().data(), vole_com_data.v_mask().data(), proof.qs_proof().data(),
             qs_check.data());

    // chal3 <- H_2^3(chal2 || \tilde{a}_0 || \tilde{a}_1 || ... || ctr), where ctr is chosen
    // such that the last w_grind bits of chal3 are zero ("grinding"), or via Rivain CipherPoW.
    uint32_t counter = 0;
    bool open_success = false;
    if constexpr (CipherPoW) {
        static_assert(!is_owf_with_aes_ecb(P::owf_v) && !is_owf_with_aes_em(P::owf_v),
                      "Rivain CipherPoW requires a non-AES OWF parameter set");
        auto h2_digest = rivain_h2_digest(chal2, qs_check, proof.qs_proof());
        ScopedZero wipe_h2(h2_digest);
        open_success = rivain_grind_and_open<typename P::bavc_t>(
            vole_com_data.forest().data(), vole_com_data.hashed_leaves().data(),
            proof.delta().data(), proof.veccom_open().data(), h2_digest, &counter);
    } else {
        hash_state_x4 grinding_hasher;
        grinding_hasher.init(S);
        grinding_hasher.update_1(chal2);
        grinding_hasher.update_1(qs_check);
        grinding_hasher.update_1(proof.qs_proof());
        open_success = grind_and_open<typename P::bavc_t>(
            vole_com_data.forest().data(), vole_com_data.hashed_leaves().data(),
            proof.delta().data(), proof.veccom_open().data(), &grinding_hasher, &counter);
    }
    // The grinding loop only fails if the 32-bit counter overflows, which happens with
    // negligible probability.
    if (!open_success) {
        throw std::runtime_error("VOLEitH: grinding failed");
    }
    for (size_t i = 0; i < 4; ++i) {
        proof.grinding_ctr()[i] = static_cast<uint8_t>(counter >> (8 * i));
    }

    assert(proof.check_format());
}

// Generate a proof that witness satisfies Relation for instance. Write the completed proof to
// proof_bytes.
//
// Throws std::bad_alloc if memory allocation fails and std::runtime_error if grinding fails (which
// happens with negligible probability). Exceptions thrown by Relation::hash_instance or
// Relation::constraints are propagated.
template <typename Relation, bool CipherPoW = USE_CIPHERPOW<Relation>>
void voleith_prove(proof_span<Relation> proof_bytes, witness_span<Relation> witness,
                   const typename Relation::instance& instance, const ProveSeed<Relation>& rho) {
    auto pending = voleith_vole_gen<Relation, CipherPoW>(
        proof_bytes, &instance, witness.template first<WITNESS_PREFIX_BYTES<Relation>>(), rho);
    voleith_prove_commit<Relation, CipherPoW>(
        proof_bytes, instance, witness.template last<WITNESS_SUFFIX_BYTES<Relation>>(),
        std::move(pending));
}

template <typename Relation> struct PendingVerification {
    std::array<uint8_t, relation_params<Relation>::CONSTS::VOLE_CHECK::CHALLENGE_BYTES> chal1;
    faest::vole_commit_data<relation_params<Relation>, true> vole_com_data;
    faest::block_secpar<relation_params<Relation>::secpar_v> delta; // lifted
    bool delayed_instance;
};

// Reconstruct the verifier's VOLE keys from the proof. This is the verifier's counterpart to
// voleith_vole_gen: if instance is given, then bind it during this step; otherwise, delay
// binding to the next step. chal1_binder must match the value picked by the prover.
//
// Returns the verifier's state to be consumed by voleith_verify_commit, or nothing if the proof is
// deemed invalid at this point.
//
// Throws std::bad_alloc if memory allocation fails. Exceptions thrown by Relation::hash_instance
// are propagated. An invalid proof never causes an exception.
template <typename Relation, bool CipherPoW = USE_CIPHERPOW<Relation>>
std::optional<PendingVerification<Relation>>
voleith_vole_reconstruct(const_proof_span<Relation> proof_bytes,
                         const typename Relation::instance* instance,
                         std::span<const uint8_t> chal1_binder = {}) {
    using namespace faest;
    using P = relation_params<Relation>;
    using CP = P::CONSTS;
    constexpr auto S = P::secpar_v;

    const faest_signature<P> proof = proof_bytes.data();
    if (!proof.check_format()) {
        return std::nullopt;
    }

    hash_state hasher;

    const auto mu = hash_mu<Relation>(instance);

    // iv <- H_4(iv^pre || mu)
    block128 iv;
    hasher.init(S);
    hasher.update(proof.iv_pre());
    hasher.update(&mu, sizeof(mu));
    hasher.update_byte(4); // domain separator for H_4
    hasher.finalize(&iv, sizeof(iv));
    if constexpr (CipherPoW) {
        static_assert(!is_owf_with_aes_ecb(P::owf_v) && !is_owf_with_aes_em(P::owf_v),
                      "Rivain CipherPoW requires a non-AES OWF parameter set");
        // Rivain Configuration 2 plaintext domain separation: clear bit 0 of byte 4
        // (untouched add32 lane 1) on all VOLEitH PRG/BAVC/leaf-hash AES calls.
        std::array<uint8_t, sizeof(iv)> iv_b{};
        ScopedZero wipe_iv(iv_b);
        memcpy(iv_b.data(), &iv, sizeof(iv));
        iv_b[4] &= 0xfeu;
        memcpy(&iv, iv_b.data(), sizeof(iv));
    }

    block_secpar<S> delta;
    memcpy(&delta, proof.delta().data(), sizeof(delta));

    auto allocated_vole_com_data = vole_commit_data<P, true>::alloc();
    if (!allocated_vole_com_data) {
        throw std::bad_alloc();
    }
    auto& vole_com_data = *allocated_vole_com_data;

    std::array<uint8_t, CP::VOLE_COMMIT_CHECK_SIZE> vole_commit_check;
    if (!crt_vole_reconstruct<P>(iv, vole_com_data, delta, proof.vole_commitment_corrections(),
                                 proof.veccom_open(), vole_commit_check,
                                 proof.vole_commitment_cmult())) {
        return std::nullopt;
    }
    delta = crt_lift_delta<P>(delta);

    // chal1 <- H_2^1(mu || com || c_1 || ... || c_\tau-1 || c_mult || iv_pre || chal1_binder)
    std::array<uint8_t, CP::VOLE_CHECK::CHALLENGE_BYTES> chal1;
    hasher.init(S);
    hasher.update(&mu, sizeof(mu));
    hasher.update(vole_commit_check);
    hasher.update(proof.vole_commitment_corrections());
    hasher.update(proof.vole_commitment_cmult());
    hasher.update(proof.iv_pre());
    hasher.update(chal1_binder);
    hasher.update_byte(8 + 1); // domain separator for H_2^1
    hasher.finalize(chal1);

    return PendingVerification<Relation>{chal1, std::move(vole_com_data), delta,
                                         instance == nullptr};
}

// Finish verifying the proof for instance. This is the verifier's counterpart to
// voleith_prove_commit. chal2_binder must match the value picked by the prover.
//
// Returns false if the proof is invalid.
//
// Throws std::bad_alloc if memory allocation fails. Exceptions thrown by Relation::hash_instance or
// Relation::constraints are propagated. An invalid proof never causes an exception.
template <typename Relation, bool CipherPoW = USE_CIPHERPOW<Relation>>
bool voleith_verify_commit(const_proof_span<Relation> proof_bytes,
                           const typename Relation::instance& instance,
                           PendingVerification<Relation> pending,
                           std::span<const uint8_t> chal2_binder = {}) {
    using namespace faest;
    using P = relation_params<Relation>;
    using CP = P::CONSTS;
    using OC = P::OWF_CONSTS;
    constexpr auto S = P::secpar_v;

    const auto& [chal1, vole_com_data, delta, delayed_instance] = pending;
    const faest_signature<P> proof = proof_bytes.data();

    hash_state hasher;

    // chal2 <- H_2^2(chal1 || \tilde{u} || h_V || [mu] || chal2_binder || d),
    // where mu is included only for delayed instance binding.
    std::array<uint8_t, CP::QS::CHALLENGE_BYTES> chal2;
    hasher.init(S);
    hasher.update(chal1);
    kos_vole_check_receiver<P>(delta,
                               vole_com_data.q().template subspan<0, CP::VOLE_CORRECTION_ROWS>(),
                               vole_com_data.q_mask(), chal1, proof.vole_check_proof(), hasher);
    if (delayed_instance) {
        const auto mu = hash_mu<Relation>(&instance);
        hasher.update(&mu, sizeof(mu));
    }
    hasher.update(chal2_binder);
    hasher.update(proof.correction());
    hasher.update_byte(8 + 2); // domain separator for H_2^2
    hasher.finalize(chal2);

    // Apply the correction d to the verifier's VOLE keys on the witness rows: q_i += d_i * Delta.
    {
        const auto d = proof.correction();
        const auto q = vole_com_data.q();
        for (size_t i = 0; i < OC::WITNESS_BITS; ++i) {
            if ((d[i / 8] >> (i % 8)) & 1) {
                q[i] = q[i] ^ delta;
            }
        }
    }

    quicksilver_state<S, true, OC::QS_DEGREE> qs(vole_com_data.q().data(),
                                                 Relation::NUM_CONSTRAINTS, delta, chal2.data());
    Relation::constraints(&qs, instance, std::span<const uint8_t, CP::QS::CHALLENGE_BYTES>(chal2));

    std::array<uint8_t, CP::QS::CHECK_BYTES> qs_check;
    qs.verify(vole_com_data.q_mask().data(), proof.qs_proof().data(), qs_check.data());

    if constexpr (CipherPoW) {
        static_assert(!is_owf_with_aes_ecb(P::owf_v) && !is_owf_with_aes_em(P::owf_v),
                      "Rivain CipherPoW requires a non-AES OWF parameter set");
        auto h2_digest = rivain_h2_digest(chal2, qs_check, proof.qs_proof());
        ScopedZero wipe_h2(h2_digest);
        return rivain_verify_pow_and_delta<typename P::bavc_t>(h2_digest, proof.grinding_ctr(),
                                                               proof.delta());
    } else {
        // chal3 <- H_2^3(chal2 || \tilde{a}_0 || \tilde{a}_1 || ... || ctr)
        block_secpar<S> delta_check;
        hasher.init(S);
        hasher.update(chal2);
        hasher.update(qs_check);
        hasher.update(proof.qs_proof());
        hasher.update(proof.grinding_ctr());
        hasher.update_byte(8 + 3); // domain separator for H_2^3
        hasher.finalize(&delta_check, sizeof(delta_check));

        return memcmp(proof.delta().data(), &delta_check, sizeof(delta_check)) == 0;
    }
}

// Verify a proof of knowledge of a witness that satisfies Relation for instance.
//
// Returns false if the proof is invalid.
//
// Throws std::bad_alloc if memory allocation fails. Exceptions thrown by Relation::hash_instance or
// Relation::constraints are propagated. An invalid proof never causes an exception.
template <typename Relation, bool CipherPoW = USE_CIPHERPOW<Relation>>
bool voleith_verify(const_proof_span<Relation> proof_bytes,
                    const typename Relation::instance& instance) {
    auto pending = voleith_vole_reconstruct<Relation, CipherPoW>(proof_bytes, &instance);
    return pending &&
           voleith_verify_commit<Relation, CipherPoW>(proof_bytes, instance, std::move(*pending));
}

} // namespace vole_mole::detail

#endif
