// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The two-dimensional arithmetic the nameplate motion is written in, translated
// from upstream's `include/Math/Primitives.h`, `include/Constants.h` and
// `NamePlateSettings.h`.
//
// Upstream's `Vec2`/`Rect` are a small header-only math library it shares
// with the rest of its plugin; this plugin has no such library and no other
// consumer of one, so what is here is the subset the motion actually uses --
// `Vec2<T>` with the operators the entry's expressions spell, `Rect<T>` with
// the one method they call, and the three scalars (`kEps4f`, `kTunedFps`) and
// `perFrame` that set the animation's rate.
//
// Two details are load-bearing rather than stylistic:
//
//   * **`Rect`'s field order is `min_y, min_x, max_y, max_x`.**  That is the
//     upstream's order (`Primitives.h:647-670`), and the motion constructs a
//     rectangle by brace initialization:
//
//         Rectf{0.0f, -max.x, max.y, max.x}.clamp(target_offset)
//
//     which is `min_y = 0`, `min_x = -max.x`, `max_y = max.y`, `max_x = max.x`
//     only when the fields are in that order.  Reordering them would still
//     compile and would clamp the wrong axes.
//   * **`perFrame` is upstream's frame-rate compensation**, not a plain
//     exponential step: `1 - (1 - k)^(delta * 60)` turns a per-frame fraction
//     tuned at 60 fps into the same fraction at the scene's own delta.  Every
//     animation constant in the motion is tuned against it.
//
// Upstream's `#pragma pack(push, 2)` around `Rect` is deliberately absent:
// it exists for the GPU-facing structs in the same header, and no motion code
// hands a `Rect` to the client.  Upstream's `union` of named views is
// absent for the same reason -- the motion reads `.x`/`.y` and `.min_x` and
// nothing else -- and the names it does read are kept.
#pragma once

#include <algorithm>
#include <cmath>
#include <cstddef>

namespace nameplates {

// `Vec2<T>` (`Primitives.h:7-133`), with the operators the entry's motion
// spells.  The union of views (`u/v`, `width/height`) is dropped: it is
// convenience for other callers, and a second name for the same two floats is
// exactly what a translation should not invent a use for.
template <typename T>
struct Vec2 {
    T x{};
    T y{};

    constexpr Vec2() noexcept = default;

    constexpr Vec2(T x, T y) noexcept : x(x), y(y) {}

    [[nodiscard]] constexpr T& operator[](size_t index) noexcept {
        return index == 0 ? x : y;
    }

    [[nodiscard]] constexpr const T& operator[](size_t index) const noexcept {
        return index == 0 ? x : y;
    }

    [[nodiscard]] constexpr Vec2 operator+(const Vec2& rhs) const noexcept {
        return {x + rhs.x, y + rhs.y};
    }

    [[nodiscard]] constexpr Vec2 operator-(const Vec2& rhs) const noexcept {
        return {x - rhs.x, y - rhs.y};
    }

    [[nodiscard]] constexpr Vec2 operator*(T scalar) const noexcept {
        return {x * scalar, y * scalar};
    }

    [[nodiscard]] constexpr Vec2 operator/(T scalar) const noexcept {
        return {x / scalar, y / scalar};
    }

    [[nodiscard]] constexpr Vec2 operator*(const Vec2& rhs) const noexcept {
        return {x * rhs.x, y * rhs.y};
    }

    [[nodiscard]] constexpr Vec2 operator-() const noexcept {
        return {-x, -y};
    }

    constexpr Vec2& operator+=(const Vec2& rhs) noexcept {
        x += rhs.x;
        y += rhs.y;
        return *this;
    }

    constexpr Vec2& operator-=(const Vec2& rhs) noexcept {
        x -= rhs.x;
        y -= rhs.y;
        return *this;
    }

    constexpr Vec2& operator*=(T scalar) noexcept {
        x *= scalar;
        y *= scalar;
        return *this;
    }

    constexpr Vec2& operator/=(T scalar) noexcept {
        x /= scalar;
        y /= scalar;
        return *this;
    }

    constexpr bool operator==(const Vec2& rhs) const noexcept {
        return x == rhs.x && y == rhs.y;
    }
};

template <typename T>
constexpr Vec2<T> operator*(T scalar, const Vec2<T>& v) noexcept {
    return v * scalar;
}

using Vec2f = Vec2<float>;

// The frame's `ndc_proj_` is read as two adjacent floats, so the plugin's two
// floats have to be exactly that and nothing else.
static_assert(sizeof(Vec2f) == sizeof(float) * 2, "Vec2f must be two floats");

// `Rect<T>` (`Primitives.h:647-731`), field order unchanged.  Only `clamp` is
// here; the motion constructs the rectangle literally and never calls the rest.
template <typename T>
struct Rect {
    T min_y{};
    T min_x{};
    T max_y{};
    T max_x{};

    constexpr Rect() noexcept = default;

    constexpr Rect(T min_y, T min_x, T max_y, T max_x) noexcept
        : min_y(min_y), min_x(min_x), max_y(max_y), max_x(max_x) {}

    // `Primitives.h:716-720`: clamps into the stored bounds without normalizing,
    // which is why the constructor's argument order matters.
    [[nodiscard]] constexpr Vec2<T> clamp(const Vec2<T>& pt) const noexcept {
        return {std::clamp(pt.x, min_x, max_x), std::clamp(pt.y, min_y, max_y)};
    }
};

using Rectf = Rect<float>;

// `Constants.h:3`.  The epsilon every "has it arrived" test in the motion uses;
// it is upstream's number, not a tolerance chosen here.
inline constexpr float kEps4f = 1e-4f;

// `NamePlateSettings.h:173-178`.
inline constexpr float kTunedFps = 60.0f;

inline float perFrame(float k, float delta) {
    return 1.0f - std::pow(1.0f - std::min(k, 0.99f), delta * kTunedFps);
}

}  // namespace nameplates
