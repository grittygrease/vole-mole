// Constant-time helpers.

#ifndef VOLE_MOLE_CT_HPP
#define VOLE_MOLE_CT_HPP

#include <cstddef>
#include <cstdint>
#include <type_traits>

namespace vole_mole::detail {

// Return x, hiding its value from the optimizer.
inline uint64_t value_barrier(uint64_t x) {
    __asm__("" : "+r"(x));
    return x;
}

// All ones if x == 0, otherwise zero.
inline uint64_t ct_is_zero_mask(uint64_t x) {
    x = value_barrier(x);
    return ((x | (0 - x)) >> 63) - 1;
}

// All ones if a == b, otherwise zero.
inline uint64_t ct_eq_mask(uint64_t a, uint64_t b) { return ct_is_zero_mask(a ^ b); }

// Wipe memory so the compiler cannot optimize away clearing sensitive buffers.
inline void secure_zero(void* ptr, size_t len) noexcept {
    auto* p = static_cast<volatile uint8_t*>(ptr);
    for (size_t i = 0; i < len; ++i) {
        p[i] = 0;
    }
    __asm__ volatile("" : : "r"(ptr) : "memory");
}

template <typename T> struct ScopedZero {
    static_assert(std::is_trivially_copyable_v<T>);
    T& obj;
    explicit ScopedZero(T& ref) noexcept : obj(ref) {}
    ScopedZero(const ScopedZero&) = delete;
    ScopedZero& operator=(const ScopedZero&) = delete;
    ~ScopedZero() noexcept { secure_zero(&obj, sizeof(T)); }
};

} // namespace vole_mole::detail

#endif
