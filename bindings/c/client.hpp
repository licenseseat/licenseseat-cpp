#pragma once

#include <licenseseat/licenseseat.hpp>

#include <mutex>
#include <utility>

// Private layout. A handle owns one independent in-memory SDK session.
struct licenseseat_client {
    explicit licenseseat_client(licenseseat::Config config) : sdk(std::move(config)) {}

    licenseseat::Client sdk;
    std::mutex mutex;
    bool validated = false;
};
