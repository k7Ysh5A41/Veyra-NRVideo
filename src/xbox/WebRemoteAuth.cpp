// SPDX-License-Identifier: GPL-3.0-only
// Port of the XAL/SISU request flow from XboxWebRemote (MIT), using WinHTTP and Windows CNG.
#include "veyra/xbox/WebRemoteAuth.h"

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <objbase.h>

#include <algorithm>
#include <array>
#include <vector>
#include <nlohmann/json.hpp>

namespace veyra::xbox::webremote {
namespace {

using json = nlohmann::json;
using Bytes = std::vector<uint8_t>;

void checked(NTSTATUS status) {
    if (status < 0) throw std::runtime_error("XAL cryptographic operation failed");
}

struct Algorithm {
    BCRYPT_ALG_HANDLE value = nullptr;
    explicit Algorithm(const wchar_t* name) { checked(BCryptOpenAlgorithmProvider(&value, name, nullptr, 0)); }
    ~Algorithm() { BCryptCloseAlgorithmProvider(value, 0); }
    Algorithm(const Algorithm&) = delete;
    Algorithm& operator=(const Algorithm&) = delete;
};

struct Key {
    BCRYPT_KEY_HANDLE value = nullptr;
    ~Key() { if (value) BCryptDestroyKey(value); }
    Key() = default;
    Key(const Key&) = delete;
    Key& operator=(const Key&) = delete;
};

Bytes randomBytes(ULONG count) {
    Bytes out(count);
    checked(BCryptGenRandom(nullptr, out.data(), count, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    return out;
}

Bytes digest(std::string_view text) {
    Algorithm algorithm(BCRYPT_SHA256_ALGORITHM);
    struct Hash {
        BCRYPT_HASH_HANDLE value = nullptr;
        ~Hash() { if (value) BCryptDestroyHash(value); }
    } hash;
    checked(BCryptCreateHash(algorithm.value, &hash.value, nullptr, 0, nullptr, 0, 0));
    checked(BCryptHashData(hash.value, reinterpret_cast<PUCHAR>(const_cast<char*>(text.data())), ULONG(text.size()), 0));
    Bytes out(32);
    checked(BCryptFinishHash(hash.value, out.data(), ULONG(out.size()), 0));
    return out;
}

std::string encode(const uint8_t* data, DWORD size, bool url = false) {
    DWORD length = 0;
    const DWORD flags = CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF;
    if (!CryptBinaryToStringA(data, size, flags, nullptr, &length)) throw std::runtime_error("XAL Base64 sizing failed");
    std::string result(length, '\0');
    if (!CryptBinaryToStringA(data, size, flags, result.data(), &length)) throw std::runtime_error("XAL Base64 encoding failed");
    result.resize(length);
    if (!result.empty() && result.back() == '\0') result.pop_back();
    if (url) {
        std::replace(result.begin(), result.end(), '+', '-');
        std::replace(result.begin(), result.end(), '/', '_');
        result.erase(result.find_last_not_of('=') + 1);
    }
    return result;
}

std::string encode(const Bytes& bytes, bool url = false) { return encode(bytes.data(), DWORD(bytes.size()), url); }

Bytes keyBlob(BCRYPT_KEY_HANDLE key, const wchar_t* kind) {
    ULONG size = 0;
    checked(BCryptExportKey(key, nullptr, kind, nullptr, 0, &size, 0));
    Bytes out(size);
    checked(BCryptExportKey(key, nullptr, kind, out.data(), size, &size, 0));
    out.resize(size);
    return out;
}

std::string newProof() {
    Algorithm algorithm(BCRYPT_ECDSA_P256_ALGORITHM);
    Key key;
    checked(BCryptGenerateKeyPair(algorithm.value, &key.value, 256, 0));
    checked(BCryptFinalizeKeyPair(key.value, 0));
    auto blob = keyBlob(key.value, BCRYPT_ECCPRIVATE_BLOB);
    auto proof = encode(blob);
    SecureZeroMemory(blob.data(), blob.size());
    return proof;
}

void importProof(BCRYPT_ALG_HANDLE algorithm, Key& key, const std::string& proof) {
    constexpr DWORD size = sizeof(BCRYPT_ECCKEY_BLOB) + 96;
    std::array<uint8_t, size> blob{};
    DWORD decoded = size;
    if (!CryptStringToBinaryA(proof.c_str(), DWORD(proof.size()), CRYPT_STRING_BASE64,
                              blob.data(), &decoded, nullptr, nullptr) || decoded != size)
        throw std::runtime_error("Invalid saved XAL proof key");
    const auto status = BCryptImportKeyPair(algorithm, nullptr, BCRYPT_ECCPRIVATE_BLOB, &key.value,
                                            blob.data(), decoded, 0);
    SecureZeroMemory(blob.data(), blob.size());
    checked(status);
}

json publicProof(const std::string& proof) {
    Algorithm algorithm(BCRYPT_ECDSA_P256_ALGORITHM);
    Key key;
    importProof(algorithm.value, key, proof);
    const auto blob = keyBlob(key.value, BCRYPT_ECCPUBLIC_BLOB);
    if (blob.size() != sizeof(BCRYPT_ECCKEY_BLOB) + 64) throw std::runtime_error("Invalid XAL public key");
    const auto* xy = blob.data() + sizeof(BCRYPT_ECCKEY_BLOB);
    return {{"use","sig"}, {"alg","ES256"}, {"kty","EC"}, {"crv","P-256"},
            {"x",encode(xy,32,true)}, {"y",encode(xy+32,32,true)}};
}

void appendBe(std::string& out, uint64_t value, unsigned bytes) {
    while (bytes) out += char((value >> (8 * --bytes)) & 0xff);
}

std::string signature(const std::string& proof, const std::string& path, const std::string& body, int64_t now) {
    const uint64_t ticks = (uint64_t(now) + 11644473600ULL) * 10000000;
    std::string stamp;
    appendBe(stamp, 1, 4);
    appendBe(stamp, ticks, 8);
    std::string signedData = stamp.substr(0,4);
    signedData += '\0';
    signedData += stamp.substr(4);
    signedData.append("\0POST\0", 6);
    signedData += path;
    signedData.append(2, '\0'); // path terminator, then empty Authorization
    signedData += body;
    signedData += '\0';
    auto hash = digest(signedData);
    Algorithm algorithm(BCRYPT_ECDSA_P256_ALGORITHM);
    Key key;
    importProof(algorithm.value, key, proof);
    Bytes raw(64);
    ULONG written = 0;
    checked(BCryptSignHash(key.value, nullptr, hash.data(), ULONG(hash.size()), raw.data(), ULONG(raw.size()), &written, 0));
    if (written != raw.size()) throw std::runtime_error("Invalid XAL P-1363 signature");
    stamp.append(reinterpret_cast<const char*>(raw.data()), raw.size());
    return encode(reinterpret_cast<const uint8_t*>(stamp.data()), DWORD(stamp.size()));
}

HttpsRequest signedPost(const char* host, const char* path, const std::string& body,
                        const std::string& proof, int64_t now) {
    HttpsRequest request;
    request.method = "POST";
    request.host = host;
    request.path = path;
    request.body = body;
    request.headers = {{"Content-Type","application/json"}, {"x-xbl-contract-version","1"},
        {"Cache-Control","no-store, must-revalidate, no-cache"}, {"Signature",signature(proof, path, body, now)}};
    return request;
}

std::string uuid() {
    GUID id;
    if (FAILED(CoCreateGuid(&id))) throw std::runtime_error("Failed to create Xbox device ID");
    wchar_t guid[40]{};
    if (!StringFromGUID2(id, guid, 40)) throw std::runtime_error("Failed to format Xbox device ID");
    char text[40]{};
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, guid, -1, text, sizeof(text), nullptr, nullptr))
        throw std::runtime_error("Failed to encode Xbox device ID");
    return text;
}

json responseJson(const HttpsResponse& response, const char* label) {
    if (response.status != 200) throw ServiceError(response.status, response.body, std::string(label) + " returned HTTP " + std::to_string(response.status));
    const auto data = json::parse(response.body, nullptr, false);
    if (!data.is_object()) throw std::runtime_error(std::string(label) + " returned invalid JSON");
    return data;
}

bool trustedLoginUrl(std::string_view url) {
    return url.starts_with("https://login.live.com/") || url.starts_with("https://login.microsoftonline.com/");
}

} // namespace

std::string deviceToken(HttpsTransport& transport, const std::string& proof, int64_t now) {
    const json body = {{"Properties",{{"AuthMethod","ProofOfPossession"},{"Id",uuid()},{"DeviceType","Android"},
        {"SerialNumber",uuid()},{"Version","15.0"},{"ProofKey",publicProof(proof)}}},
        {"RelyingParty","http://auth.xboxlive.com"},{"TokenType","JWT"}};
    const auto data = responseJson(transport.send(signedPost("device.auth.xboxlive.com","/device/authenticate",body.dump(),proof,now)), "Xbox device authentication");
    const auto token = data.value("Token", "");
    if (token.empty()) throw std::runtime_error("Xbox device response contained no token");
    return token;
}

Login begin(HttpsTransport& transport, int64_t now) {
    Login login;
    login.proof = newProof();
    login.device = deviceToken(transport, login.proof, now);
    login.verifier = encode(randomBytes(32), true);
    login.state = encode(randomBytes(48), true);
    login.expiresAt = now + 900;
    const json body = {{"AppId",appId},{"TitleId","328178078"},{"RedirectUri",redirectUri},
        {"DeviceToken",login.device},{"Sandbox","RETAIL"},{"TokenType","code"},{"Offers",json::array({scope})},
        {"Query",{{"display","android_phone"},{"code_challenge",encode(digest(login.verifier),true)},
                  {"code_challenge_method","S256"},{"state",login.state}}}};
    const auto response = transport.send(signedPost("sisu.xboxlive.com","/authenticate",body.dump(),login.proof,now));
    const auto data = responseJson(response, "SISU authentication");
    login.sessionId = response.sessionId;
    login.url = data.value("MsaOauthRedirect", "");
    if (!trustedLoginUrl(login.url) || login.url.find('#') != std::string::npos)
        throw std::runtime_error("SISU did not return a valid Microsoft sign-in URL");
    const auto params = data.value("MsaRequestParameters", json::object());
    for (const auto& [name, value] : params.items()) {
        if (!value.is_string()) throw std::runtime_error("Invalid SISU sign-in parameter");
        login.url += login.url.find('?') == std::string::npos ? '?' : '&';
        login.url += urlEncode(name) + "=" + urlEncode(value.get<std::string>());
    }
    return login;
}

HttpsResponse authorize(HttpsTransport& transport, const std::string& proof, const std::string& device,
                        const std::string& access, const std::string& sessionId, int64_t now) {
    json body = {{"AccessToken","t="+access},{"AppId",appId},{"DeviceToken",device},{"Sandbox","RETAIL"},
        {"SiteName","user.auth.xboxlive.com"},{"UseModernGamertag",true},{"ProofKey",publicProof(proof)}};
    if (!sessionId.empty()) body["SessionId"] = sessionId;
    return transport.send(signedPost("sisu.xboxlive.com","/authorize",body.dump(),proof,now));
}

HttpsRequest xstsRequest(const std::string& proof, const std::string& body, int64_t now) {
    return signedPost("xsts.auth.xboxlive.com","/xsts/authorize",body,proof,now);
}

HttpsRequest tokenRequest(std::initializer_list<std::pair<const char*, std::string>> fields) {
    HttpsRequest request;
    request.method = "POST";
    request.host = "login.live.com";
    request.path = "/oauth20_token.srf";
    request.headers = {{"Content-Type","application/x-www-form-urlencoded"}, {"Cache-Control","no-store"}};
    request.body = std::string("client_id=") + appId;
    for (const auto& [key, value] : fields) request.body += std::string("&") + key + "=" + urlEncode(value);
    return request;
}

} // namespace veyra::xbox::webremote
