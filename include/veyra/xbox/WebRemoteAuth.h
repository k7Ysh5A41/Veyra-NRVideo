// SPDX-License-Identifier: GPL-3.0-only
// XboxWebRemote / xal-node protocol reference. See licenses/xbox/xboxwebremote-MIT.txt.
#pragma once
#include "veyra/xbox/Https.h"

#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>
#include <utility>

namespace veyra::xbox::webremote {

inline constexpr auto appId = "000000004c20a908";
inline constexpr auto redirectUri = "ms-xal-000000004c20a908://auth";
inline constexpr auto scope = "service::user.auth.xboxlive.com::MBI_SSL";

struct Login {
    std::string url;
    std::string proof;
    std::string device;
    std::string verifier;
    std::string state;
    std::string sessionId;
    int64_t expiresAt = 0;
};

Login begin(HttpsTransport&, int64_t now);
std::string deviceToken(HttpsTransport&, const std::string& proof, int64_t now);
HttpsResponse authorize(HttpsTransport&, const std::string& proof, const std::string& device,
                        const std::string& access, const std::string& sessionId, int64_t now);
HttpsRequest xstsRequest(const std::string& proof, const std::string& body, int64_t now);
HttpsRequest tokenRequest(std::initializer_list<std::pair<const char*, std::string>> fields);

} // namespace veyra::xbox::webremote
