#pragma once

#include <cstdlib>
#include <memory>
#include <optional>
#include <string>

namespace licenseseat_example {

// A missing override selects the profile default. An explicitly empty one
// requests memory-only storage, so preserve that distinction.
inline std::optional<std::string> environment(const char* name) {
#if defined(_MSC_VER)
    char* raw = nullptr;
    const auto error = ::_dupenv_s(&raw, nullptr, name);
    const std::unique_ptr<char, decltype(&std::free)> value(raw, &std::free);
    if (error != 0) return std::string{};
    if (!value) return std::nullopt;
    return std::string(value.get());
#else
    const char* value = std::getenv(name);
    if (!value) return std::nullopt;
    return std::string(value);
#endif
}

}  // namespace licenseseat_example
