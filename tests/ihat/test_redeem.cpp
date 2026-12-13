// Tests for the redemption proof relation.

#include "vole_mole/ihat.hpp"
#include "vole_mole/keccak.hpp"
#include "vole_mole/uov.hpp"

#include "ihat/circuit.hpp"     // internal
#include "ihat/commit.hpp"      // internal
#include "ihat/redeem.hpp"      // internal
#include "keccak/segmented.hpp" // internal

#include "test.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

using namespace vole_mole;
using namespace vole_mole::ihat;
using namespace vole_mole::ihat::detail;
using vole_mole::test::filled;
using vole_mole::test::PlainQS;
using vole_mole::test::uov_key_pair;
using vole_mole::test::UovKeyPair;

namespace {

const Context CTX_ISS = filled<CTX_BYTES>(0x10);
const Context CTX_RED = filled<CTX_BYTES>(0x20);
const ChallengeDigest CHALLENGE_DIGEST = filled<CHALLENGE_DIGEST_BYTES>(0x70);
const Nullifier NF = filled<NF_BYTES>(0x30);
const Opening R = filled<R_BYTES>(0x40);

using Witness = std::array<uint8_t, REDEEM_WITNESS_BYTES>;

// Three distinct Anchors. The issuing Anchor is the fixed test key pair, at index ISSUER.
struct Anchors {
    UovKeyPair a{uov::SecretKey{filled<uov::SECRET_KEY_BYTES>(0x61)}};
    UovKeyPair c{uov::SecretKey{filled<uov::SECRET_KEY_BYTES>(0x62)}};
    std::array<AnchorRef, 3> keys = {a.pk, uov_key_pair().pk, c.pk};
};
constexpr size_t ISSUER = 1;

const Anchors& anchors() {
    static const Anchors a;
    return a;
}

const uov::Preimage& signature() {
    static const uov::Preimage s =
        uov_key_pair().sk.derive_preimage(commit(NF, CTX_ISS, CTX_RED, R));
    return s;
}

RedeemRelation::instance make_instance(AnchorSpan keys = anchors().keys) {
    return {keys, NF, CTX_ISS, CTX_RED, CHALLENGE_DIGEST};
}

Witness honest_witness(size_t i = ISSUER) {
    return encode_redeem_witness(NF, CTX_ISS, CTX_RED, R, signature(), i);
}

std::vector<bool> evaluate(const Witness& w, const RedeemRelation::instance& x) {
    // An arbitrary QuickSilver challenge, from which the random linear combination is derived.
    static const auto chal2 = filled<RedeemParams::CONSTS::QS::CHALLENGE_BYTES>(0x50);
    PlainQS qs{w.data(), {}};
    RedeemRelation::constraints(&qs, x, chal2);
    return qs.violated;
}

size_t count_violated(const std::vector<bool>& v) {
    size_t n = 0;
    for (bool b : v) {
        n += b;
    }
    return n;
}

// Indices of the selector constraints for the 6-bit binary-tree selector.
constexpr size_t SELECTOR_OFF =
    8 * REDEEM_WIT_OFF_B; // 6 bit constraints + 2 zero-pad constraints + range checks

} // namespace

TEST(RedeemRelation, HonestWitnessSatisfiesAllConstraints) {
    const auto violated = evaluate(honest_witness(), make_instance());
    EXPECT_EQ(violated.size(), RedeemRelation::NUM_CONSTRAINTS);
    EXPECT_EQ(count_violated(violated), 0u);
}

// The issuing Anchor may be anywhere in the Anchor Set, including when it's the only Anchor.
TEST(RedeemRelation, HonestWitnessAtEveryPosition) {
    const uov::PublicKey& issuer = uov_key_pair().pk;
    const uov::PublicKey& other = anchors().keys[0];
    for (const size_t n : {size_t{1}, size_t{2}, size_t{5}}) {
        for (size_t i = 0; i < n; ++i) {
            std::vector<AnchorRef> keys(n, other);
            keys[i] = issuer;
            const auto violated = evaluate(honest_witness(i), make_instance(keys));
            EXPECT_EQ(violated.size(), RedeemRelation::NUM_CONSTRAINTS);
            EXPECT_EQ(count_violated(violated), 0u) << "n = " << n << ", i = " << i;
        }
    }
}

TEST(RedeemRelation, HonestWitnessForLargestAnchorSet) {
    std::vector<AnchorRef> keys(MAX_ANCHORS, anchors().keys[0]);
    keys.back() = uov_key_pair().pk;
    EXPECT_EQ(count_violated(evaluate(honest_witness(MAX_ANCHORS - 1), make_instance(keys))), 0u);
}

// Every bit of the witness matters: r and the intermediate states determine the commitment, s
// determines the signature, and b determines the selected Anchor.
TEST(RedeemRelation, AnyWitnessBitFlipViolatesAConstraint) {
    const auto honest = honest_witness();
    const auto x = make_instance();
    for (size_t i = 0; i < REDEEM_WITNESS_BITS; ++i) {
        auto w = honest;
        w[i / 8] ^= static_cast<uint8_t>(1u << (i % 8));
        EXPECT_GT(count_violated(evaluate(w, x)), 0u)
            << "flipping witness bit " << i << " is not detected";
    }
}

TEST(RedeemRelation, RejectsWrongSelector) {
    const auto x = make_instance();
    const auto honest = honest_witness();

    // Another Anchor is selected.
    for (size_t u = 0; u < x.anchors.size(); ++u) {
        if (u != ISSUER) {
            EXPECT_GT(count_violated(evaluate(honest_witness(u), x)), 0u) << "selected " << u;
        }
    }

    // An index beyond the end of the Anchor Set is selected.
    for (const size_t u : {x.anchors.size(), MAX_ANCHORS - 1}) {
        auto w = honest;
        w[REDEEM_WIT_OFF_B] = static_cast<uint8_t>(u);
        const auto violated = evaluate(w, x);
        EXPECT_GT(count_violated(violated), 0u) << "selected " << u;
    }
}

// Unused upper bits (bits 6 and 7) of the 1-byte binary selector are constrained to zero.
TEST(RedeemRelation, RejectsSelectorPaddingBits) {
    const auto x = make_instance();
    const auto honest = honest_witness();
    for (const uint8_t mask : {uint8_t{0x40}, uint8_t{0x80}, uint8_t{0xc0}}) {
        auto w = honest;
        w[REDEEM_WIT_OFF_B] |= mask;
        const auto violated = evaluate(w, x);
        EXPECT_GT(count_violated(violated), 0u) << "pad mask " << unsigned(mask);
        EXPECT_TRUE(violated[SELECTOR_OFF + 6] || violated[SELECTOR_OFF + 7]);
    }
}

TEST(RedeemRelation, WrongInstanceViolatesAConstraint) {
    const auto w = honest_witness();

    auto x = make_instance();
    x.nf[0] ^= 1;
    EXPECT_GT(count_violated(evaluate(w, x)), 0u) << "nf";

    x = make_instance();
    x.ctx_iss[0] ^= 1;
    EXPECT_GT(count_violated(evaluate(w, x)), 0u) << "ctx_iss";

    x = make_instance();
    x.ctx_red[CTX_BYTES - 1] ^= 0x80;
    EXPECT_GT(count_violated(evaluate(w, x)), 0u) << "ctx_red";

    // The issuing Anchor is moved or removed.
    auto keys = anchors().keys;
    std::swap(keys[0], keys[ISSUER]);
    EXPECT_GT(count_violated(evaluate(w, make_instance(keys))), 0u) << "moved";
    keys = anchors().keys;
    keys[ISSUER] = keys[0];
    EXPECT_GT(count_violated(evaluate(w, make_instance(keys))), 0u) << "removed";
    EXPECT_GT(count_violated(evaluate(w, make_instance(AnchorSpan(keys).first(ISSUER)))), 0u)
        << "truncated";
}

// The witness is consistent with the plaintext commitment.
TEST(RedeemRelation, WitnessIsConsistent) {
    using namespace keccak::detail;
    const auto w = honest_witness();
    Kp800State state;
    std::copy_n(w.begin() + REDEEM_WIT_OFF_STATES + (NUM_COMMITTED_STATES - 1) * KP800_STATE_BYTES,
                KP800_STATE_BYTES, state.begin());
    keccak_p800_rounds(state, SEGMENT_START[NUM_COMMITTED_STATES], FINAL_ROUNDS);
    EXPECT_TRUE(
        std::equal(state.begin(), state.begin() + uov::M, commit(NF, CTX_ISS, CTX_RED, R).begin()));
}
