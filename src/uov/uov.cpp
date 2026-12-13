#include "vole_mole/uov.hpp"

#include "vole_mole/random.hpp"

#include "ct.hpp"
#include "uov/public_key.hpp"

#include "hash.hpp"       // from faest-arch-opt
#include "parameters.hpp" // from faest-arch-opt

extern "C" {
#include "ov.h"         // from pqov
#include "ov_keypair.h" // from pqov
#include "params.h"     // from pqov
#include "randomness.h" // from faest-arch-opt
}

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <span>
#include <stdexcept>
#include <utility>

// pqov normally implements randombytes() with OpenSSL. We build it without OpenSSL, in which case
// the application must provide it.
extern "C" void PQOV_NAMESPACE(randombytes)(unsigned char* x, unsigned long long xlen) {
    if (rand_bytes(x, static_cast<size_t>(xlen)) != 0) {
        std::abort(); // pqov has no way to report the failure
    }
}

namespace vole_mole::uov {

// Check that pqov is built with the expected variant and parameter set.
static_assert(_GFSIZE == 256 && N == _PUB_N_BYTE && M == _PUB_M_BYTE);
static_assert(OV_PUBLICKEYBYTES == sizeof(cpk_t) && OV_SECRETKEYBYTES == sizeof(sk_t));
static_assert(SECRET_KEY_BYTES == LEN_SKSEED);
static_assert(PUBLIC_KEY_BYTES == sizeof(cpk_t));
static_assert(detail::V == _V && detail::EXPANDED_PUBLIC_KEY_BYTES == sizeof(pk_t));
static_assert(detail::EXPANDED_PUBLIC_KEY_BYTES == _PK_P1_BYTE + _PK_P2_BYTE + _PK_P3_BYTE);

SecretKeyBytes generate_secret_key_bytes() { return vole_mole::random_bytes<SECRET_KEY_BYTES>(); }

struct SecretKey::Impl {
    sk_t sk;
    PublicKeyBytes public_key;
    std::unique_ptr<PublicKey> expanded_public_key;
};

struct PublicKey::Impl {
    pk_t pk;
    detail::PublicKeyDigest digest;
};

SecretKey::SecretKey(const SecretKeyBytes& bytes) : impl_(std::make_unique<Impl>()) {
    cpk_t cpk;
    if (generate_keypair_pkc(&cpk, &impl_->sk, bytes.data()) != 0) {
        vole_mole::detail::secure_zero(&impl_->sk, sizeof(impl_->sk));
        throw std::runtime_error("UOV key generation failed");
    }
    try {
        // Copy rather than cast; see PublicKey::PublicKey().
        std::memcpy(impl_->public_key.data(), &cpk, sizeof(cpk));
        impl_->expanded_public_key = std::make_unique<PublicKey>(impl_->public_key);
    } catch (...) {
        vole_mole::detail::secure_zero(&impl_->sk, sizeof(impl_->sk));
        throw;
    }
}

SecretKey::SecretKey(SecretKey&&) noexcept = default;

SecretKey& SecretKey::operator=(SecretKey&& other) noexcept {
    if (this != &other) {
        if (impl_) {
            vole_mole::detail::secure_zero(&impl_->sk, sizeof(impl_->sk));
        }
        impl_ = std::move(other.impl_);
    }
    return *this;
}

SecretKey::~SecretKey() {
    if (impl_) {
        vole_mole::detail::secure_zero(&impl_->sk, sizeof(impl_->sk));
    }
}

const PublicKeyBytes& SecretKey::public_key_bytes() const { return impl_->public_key; }

const PublicKey& SecretKey::expanded_public_key() const { return *impl_->expanded_public_key; }

PublicKey::PublicKey(const PublicKeyBytes& bytes) : impl_(std::make_unique<Impl>()) {
    // cpk_t is a packed struct of byte arrays, so `bytes` has exactly its layout, but casting
    // `bytes.data()` to `const cpk_t*` is technically undefined behavior: no cpk_t object exists
    // there, and C++ only allows accessing an object through a pointer to its own type (or as
    // bytes). Copying is well-defined and cheap relative to expanding the key.
    cpk_t cpk;
    std::memcpy(&cpk, bytes.data(), sizeof(cpk));
    expand_pk(&impl_->pk, &cpk); // always returns 0

    faest::hash_state hasher;
    hasher.init(faest::secpar::s256);
    hasher.update(bytes);
    hasher.finalize(impl_->digest);
}

PublicKey::PublicKey(PublicKey&&) noexcept = default;
PublicKey& PublicKey::operator=(PublicKey&&) noexcept = default;
PublicKey::~PublicKey() = default;

Preimage SecretKey::derive_preimage(const Target& target) const {
    Preimage preimage;
    if (ov_derive_preimage(preimage.data(), &impl_->sk, target.data()) != 0) {
        throw std::runtime_error("UOV preimage derivation failed");
    }
    return preimage;
}

Target PublicKey::eval(const Preimage& preimage) const {
    // The preimage may be secret, so use the constant-time evaluation rather
    // than ov_publicmap() (the default), whose memory accesses depend on the input.
    Target target;
    ov_publicmap_ct(target.data(), impl_->pk.pk, preimage.data());
    return target;
}

std::span<const uint8_t, detail::EXPANDED_PUBLIC_KEY_BYTES>
detail::PublicKeyAccess::expanded(const PublicKey& pk) {
    return std::span<const uint8_t, EXPANDED_PUBLIC_KEY_BYTES>(pk.impl_->pk.pk,
                                                               EXPANDED_PUBLIC_KEY_BYTES);
}

const detail::PublicKeyDigest& detail::PublicKeyAccess::digest(const PublicKey& pk) {
    return pk.impl_->digest;
}

} // namespace vole_mole::uov
