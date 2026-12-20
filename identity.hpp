#pragma once

#include "audit.hpp"
#include "models.hpp"
#include "policy.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/param_build.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace sealdesk
{

inline std::string b64url_encode(std::span<const std::uint8_t> data)
{
    static constexpr char kTbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    for (std::size_t i = 0; i < data.size(); i += 3)
    {
        std::uint32_t v = static_cast<std::uint32_t>(data[i]) << 16;
        if (i + 1 < data.size()) v |= static_cast<std::uint32_t>(data[i + 1]) << 8;
        if (i + 2 < data.size()) v |= static_cast<std::uint32_t>(data[i + 2]);
        out.push_back(kTbl[(v >> 18) & 0x3F]);
        out.push_back(kTbl[(v >> 12) & 0x3F]);
        if (i + 1 < data.size()) out.push_back(kTbl[(v >> 6) & 0x3F]);
        if (i + 2 < data.size()) out.push_back(kTbl[v & 0x3F]);
    }
    return out;
}

inline std::optional<std::vector<std::uint8_t>> b64url_decode(std::string_view in)
{
    while (!in.empty() && in.back() == '=')
    {
        in.remove_suffix(1);
    }
    if (in.empty() || in.size() % 4 == 1)
    {
        return std::nullopt;
    }

    auto val = [](unsigned char c) -> int
    {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
        if (c >= '0' && c <= '9') return 52 + (c - '0');
        if (c == '-' || c == '+') return 62;
        if (c == '_' || c == '/') return 63;
        return -1;
    };

    std::vector<std::uint8_t> out;
    out.reserve((in.size() * 3) / 4);
    std::uint32_t buf = 0;
    int bits = 0;
    for (unsigned char c : in)
    {
        int d = val(c);
        if (d < 0)
        {
            return std::nullopt;
        }
        buf = (buf << 6) | static_cast<std::uint32_t>(d);
        bits += 6;
        if (bits >= 8)
        {
            bits -= 8;
            out.push_back(static_cast<std::uint8_t>((buf >> bits) & 0xFF));
        }
    }
    return out;
}

inline std::string issue_hs256_jwt(
    const UserIdentity& u,
    std::span<const std::uint8_t> key,
    std::string_view issuer = "sealdesk-sso",
    std::string_view audience = "sealdesk-gateway",
    int ttl_s = 3600)
{
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();

    const std::string header = R"({"alg":"HS256","typ":"JWT"})";
    std::string roles_json = "[";
    for (std::size_t i = 0; i < u.roles.size(); ++i)
    {
        if (i != 0)
        {
            roles_json.push_back(',');
        }
        roles_json += detail::json_escape(u.roles[i]);
    }
    roles_json.push_back(']');

    const std::string payload =
        "{\"aud\":" + detail::json_escape(audience) +
        ",\"clearance\":" + detail::json_escape(to_string(u.clearance)) +
        ",\"department\":" + detail::json_escape(u.department) +
        ",\"email\":" + detail::json_escape(u.email) +
        ",\"exp\":" + std::to_string(now + ttl_s) +
        ",\"iat\":" + std::to_string(now) +
        ",\"iss\":" + detail::json_escape(issuer) +
        ",\"name\":" + detail::json_escape(u.name) +
        ",\"nbf\":" + std::to_string(now) +
        ",\"roles\":" + roles_json +
        ",\"sub\":" + detail::json_escape(u.sub) + "}";

    const std::string h_b64 = b64url_encode(
        {reinterpret_cast<const std::uint8_t*>(header.data()), header.size()});
    const std::string p_b64 = b64url_encode(
        {reinterpret_cast<const std::uint8_t*>(payload.data()), payload.size()});
    const std::string input = h_b64 + "." + p_b64;

    std::array<std::uint8_t, 32> mac{};
    unsigned int mac_len = 0;
    HMAC(EVP_sha256(),
         key.data(), static_cast<int>(key.size()),
         reinterpret_cast<const unsigned char*>(input.data()), input.size(),
         mac.data(), &mac_len);
    return input + "." + b64url_encode(mac);
}

namespace detail
{

struct JwtClaims
{
    StringMap<std::string> strings;
    StringMap<double> numbers;
    std::vector<std::string> roles;
};

inline void skip_ws(std::string_view s, std::size_t& pos)
{
    while (pos < s.size() && std::isspace(static_cast<unsigned char>(s[pos])) != 0)
    {
        ++pos;
    }
}

inline std::optional<std::string> scan_json_string(std::string_view s, std::size_t& pos)
{
    if (pos >= s.size() || s[pos] != '"')
    {
        return std::nullopt;
    }
    ++pos;
    std::string out;
    while (pos < s.size())
    {
        char c = s[pos++];
        if (c == '"')
        {
            return out;
        }
        if (c == '\\')
        {
            if (pos >= s.size())
            {
                return std::nullopt;
            }
            char esc = s[pos++];
            switch (esc)
            {
                case '"':  out.push_back('"');  break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/');  break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                default:   return std::nullopt;
            }
        }
        else if (static_cast<unsigned char>(c) < 0x20)
        {
            return std::nullopt;
        }
        else
        {
            out.push_back(c);
        }
    }
    return std::nullopt;
}

inline bool skip_json_value(std::string_view s, std::size_t& pos)
{
    skip_ws(s, pos);
    if (pos >= s.size())
    {
        return false;
    }
    if (s[pos] == '"')
    {
        return scan_json_string(s, pos).has_value();
    }
    if (s[pos] == '{' || s[pos] == '[')
    {
        char open = s[pos];
        char close = (open == '{') ? '}' : ']';
        int depth = 1;
        ++pos;
        while (pos < s.size() && depth > 0)
        {
            if (s[pos] == '"')
            {
                if (!scan_json_string(s, pos))
                {
                    return false;
                }
                continue;
            }
            if (s[pos] == open) ++depth;
            else if (s[pos] == close) --depth;
            ++pos;
        }
        return depth == 0;
    }
    std::size_t start = pos;
    while (pos < s.size() && s[pos] != ',' && s[pos] != '}' && s[pos] != ']' &&
           std::isspace(static_cast<unsigned char>(s[pos])) == 0)
    {
        ++pos;
    }
    return pos > start;
}

inline std::optional<JwtClaims> parse_jwt_object(std::string_view json)
{
    JwtClaims out;
    std::size_t pos = 0;
    skip_ws(json, pos);
    if (pos >= json.size() || json[pos] != '{')
    {
        return std::nullopt;
    }
    ++pos;
    skip_ws(json, pos);
    if (pos < json.size() && json[pos] == '}')
    {
        ++pos;
        skip_ws(json, pos);
        return (pos == json.size()) ? std::optional<JwtClaims>(std::move(out)) : std::nullopt;
    }

    while (pos < json.size())
    {
        skip_ws(json, pos);
        auto key = scan_json_string(json, pos);
        if (!key)
        {
            return std::nullopt;
        }
        skip_ws(json, pos);
        if (pos >= json.size() || json[pos] != ':')
        {
            return std::nullopt;
        }
        ++pos;
        skip_ws(json, pos);
        if (pos >= json.size())
        {
            return std::nullopt;
        }

        if (json[pos] == '"')
        {
            auto val = scan_json_string(json, pos);
            if (!val)
            {
                return std::nullopt;
            }
            if (*key == "role")
            {
                out.roles.push_back(*val);
            }
            out.strings.insert_or_assign(*key, std::move(*val));
        }
        else if (*key == "roles" && json[pos] == '[')
        {
            ++pos;
            skip_ws(json, pos);
            if (pos < json.size() && json[pos] == ']')
            {
                ++pos;
            }
            else
            {
                while (pos < json.size())
                {
                    skip_ws(json, pos);
                    auto r = scan_json_string(json, pos);
                    if (!r)
                    {
                        return std::nullopt;
                    }
                    if (!r->empty())
                    {
                        out.roles.push_back(std::move(*r));
                    }
                    skip_ws(json, pos);
                    if (pos < json.size() && json[pos] == ',')
                    {
                        ++pos;
                        continue;
                    }
                    if (pos < json.size() && json[pos] == ']')
                    {
                        ++pos;
                        break;
                    }
                    return std::nullopt;
                }
            }
        }
        else if (json[pos] == '-' || std::isdigit(static_cast<unsigned char>(json[pos])) != 0)
        {
            std::size_t start = pos;
            while (pos < json.size() && json[pos] != ',' && json[pos] != '}' &&
                   std::isspace(static_cast<unsigned char>(json[pos])) == 0)
            {
                ++pos;
            }
            try
            {
                double v = std::stod(std::string(json.substr(start, pos - start)));
                if (std::isfinite(v))
                {
                    out.numbers.insert_or_assign(*key, v);
                }
            }
            catch (...)
            {
                return std::nullopt;
            }
        }
        else
        {
            if (!skip_json_value(json, pos))
            {
                return std::nullopt;
            }
        }

        skip_ws(json, pos);
        if (pos < json.size() && json[pos] == ',')
        {
            ++pos;
            continue;
        }
        if (pos < json.size() && json[pos] == '}')
        {
            ++pos;
            skip_ws(json, pos);
            return (pos == json.size()) ? std::optional<JwtClaims>(std::move(out)) : std::nullopt;
        }
        return std::nullopt;
    }
    return std::nullopt;
}

inline bool verify_rs256_jwk(
    std::string_view signing_input,
    std::span<const std::uint8_t> sig,
    const RsaJwk& jwk)
{
    auto n_bytes = b64url_decode(jwk.n_b64u);
    auto e_bytes = b64url_decode(jwk.e_b64u);
    if (!n_bytes || !e_bytes || n_bytes->size() < 128)
    {
        return false;
    }

    std::unique_ptr<BIGNUM, decltype(&BN_free)> n(
        BN_bin2bn(n_bytes->data(), static_cast<int>(n_bytes->size()), nullptr), &BN_free);
    std::unique_ptr<BIGNUM, decltype(&BN_free)> e(
        BN_bin2bn(e_bytes->data(), static_cast<int>(e_bytes->size()), nullptr), &BN_free);
    if (!n || !e)
    {
        return false;
    }

    std::unique_ptr<OSSL_PARAM_BLD, decltype(&OSSL_PARAM_BLD_free)> bld(
        OSSL_PARAM_BLD_new(), &OSSL_PARAM_BLD_free);
    if (!bld)
    {
        return false;
    }
    if (!OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_N, n.get()) ||
        !OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_E, e.get()))
    {
        return false;
    }

    std::unique_ptr<OSSL_PARAM, decltype(&OSSL_PARAM_free)> params(
        OSSL_PARAM_BLD_to_param(bld.get()), &OSSL_PARAM_free);
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> kctx(
        EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr), &EVP_PKEY_CTX_free);
    if (!params || !kctx || EVP_PKEY_fromdata_init(kctx.get()) <= 0)
    {
        return false;
    }

    EVP_PKEY* raw_pkey = nullptr;
    if (EVP_PKEY_fromdata(kctx.get(), &raw_pkey, EVP_PKEY_PUBLIC_KEY, params.get()) <= 0 || !raw_pkey)
    {
        return false;
    }
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(raw_pkey, &EVP_PKEY_free);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> mctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!mctx)
    {
        return false;
    }
    if (EVP_DigestVerifyInit(mctx.get(), nullptr, EVP_sha256(), nullptr, pkey.get()) <= 0)
    {
        return false;
    }
    return EVP_DigestVerify(
               mctx.get(), sig.data(), sig.size(),
               reinterpret_cast<const unsigned char*>(signing_input.data()),
               signing_input.size()) == 1;
}

inline std::optional<std::string_view> find_str(const StringMap<std::string>& m, std::string_view key)
{
    auto it = m.find(key);
    if (it == m.end())
    {
        return std::nullopt;
    }
    return it->second;
}

inline std::optional<double> find_num(const StringMap<double>& m, std::string_view key)
{
    auto it = m.find(key);
    if (it == m.end())
    {
        return std::nullopt;
    }
    return it->second;
}

} // namespace detail

inline std::pair<std::optional<UserIdentity>, std::string> verify_sso_token(
    std::string_view token,
    std::span<const std::uint8_t> hs256_key,
    const SsoConfig& sso)
{
    while (!token.empty() && std::isspace(static_cast<unsigned char>(token.front())) != 0)
    {
        token.remove_prefix(1);
    }
    if (token.size() >= 7 && (token.substr(0, 7) == "Bearer " || token.substr(0, 7) == "bearer "))
    {
        token.remove_prefix(7);
        while (!token.empty() && std::isspace(static_cast<unsigned char>(token.front())) != 0)
        {
            token.remove_prefix(1);
        }
    }
    if (token.empty() || token.size() > 16384)
    {
        return {std::nullopt, "malformed SSO token"};
    }

    auto dot1 = token.find('.');
    auto dot2 = (dot1 == std::string_view::npos) ? std::string_view::npos : token.find('.', dot1 + 1);
    if (dot1 == std::string_view::npos || dot2 == std::string_view::npos ||
        token.find('.', dot2 + 1) != std::string_view::npos)
    {
        return {std::nullopt, "SSO token must have 3 JWT segments"};
    }

    const auto h_raw = b64url_decode(token.substr(0, dot1));
    const auto p_raw = b64url_decode(token.substr(dot1 + 1, dot2 - dot1 - 1));
    const auto sig = b64url_decode(token.substr(dot2 + 1));
    if (!h_raw || !p_raw || !sig)
    {
        return {std::nullopt, "invalid JWT encoding"};
    }

    const std::string_view h_json(reinterpret_cast<const char*>(h_raw->data()), h_raw->size());
    const std::string_view p_json(reinterpret_cast<const char*>(p_raw->data()), p_raw->size());
    const auto header = detail::parse_jwt_object(h_json);
    const auto claims = detail::parse_jwt_object(p_json);
    if (!header || !claims)
    {
        return {std::nullopt, "invalid JWT JSON payload"};
    }

    const auto alg = detail::find_str(header->strings, "alg");
    const std::string_view signing_input = token.substr(0, dot2);

    if (alg == "HS256")
    {
        if (hs256_key.empty() || sig->size() != 32)
        {
            return {std::nullopt, "invalid SSO token signature"};
        }
        std::array<std::uint8_t, 32> mac{};
        unsigned int mac_len = 0;
        HMAC(EVP_sha256(),
             hs256_key.data(), static_cast<int>(hs256_key.size()),
             reinterpret_cast<const unsigned char*>(signing_input.data()), signing_input.size(),
             mac.data(), &mac_len);
        if (CRYPTO_memcmp(sig->data(), mac.data(), 32) != 0)
        {
            return {std::nullopt, "invalid SSO token signature"};
        }
    }
    else if (alg == "RS256")
    {
        const auto kid = detail::find_str(header->strings, "kid");
        bool verified = false;
        for (const auto& jwk : sso.jwks)
        {
            if (kid && !kid->empty() && jwk.kid != *kid)
            {
                continue;
            }
            if (detail::verify_rs256_jwk(signing_input, *sig, jwk))
            {
                verified = true;
                break;
            }
        }
        if (!verified)
        {
            return {std::nullopt, "invalid RS256 SSO token signature"};
        }
    }
    else
    {
        return {std::nullopt, "unsupported JWT algorithm"};
    }

    const double now = std::chrono::duration<double>(
                           std::chrono::system_clock::now().time_since_epoch())
                           .count();
    const auto exp = detail::find_num(claims->numbers, "exp");
    if (!exp || now >= *exp)
    {
        return {std::nullopt, "SSO token expired or missing exp"};
    }
    if (auto nbf = detail::find_num(claims->numbers, "nbf"); nbf && now < *nbf)
    {
        return {std::nullopt, "SSO token not yet active"};
    }
    if (!sso.issuer.empty() && detail::find_str(claims->strings, "iss") != sso.issuer)
    {
        return {std::nullopt, "SSO token issuer mismatch"};
    }
    if (!sso.audience.empty() && detail::find_str(claims->strings, "aud") != sso.audience)
    {
        return {std::nullopt, "SSO token audience mismatch"};
    }

    const auto sub = detail::find_str(claims->strings, "sub");
    if (!sub || sub->empty() || claims->roles.empty())
    {
        return {std::nullopt, "SSO token missing sub or roles"};
    }

    UserIdentity u;
    u.sub = std::string(*sub);
    u.email = std::string(detail::find_str(claims->strings, "email").value_or(*sub));
    u.name = std::string(detail::find_str(claims->strings, "name").value_or(u.email));
    u.department = std::string(detail::find_str(claims->strings, "department").value_or(""));
    u.issuer = sso.issuer;
    u.roles = claims->roles;

    const auto clr = detail::find_str(claims->strings, "clearance").value_or("internal");
    if (clr == "public") u.clearance = Clearance::Public;
    else if (clr == "internal") u.clearance = Clearance::Internal;
    else if (clr == "confidential") u.clearance = Clearance::Confidential;
    else if (clr == "restricted") u.clearance = Clearance::Restricted;
    else return {std::nullopt, "SSO token invalid clearance claim"};

    return {std::move(u), ""};
}

struct EffectivePermissions
{
    std::optional<std::string> agent_id;
    std::optional<UserIdentity> user;
    std::vector<std::string> roles;
    Clearance clearance = Clearance::Restricted;
    StringSet allowed_models;
    StringSet allowed_tools;
    StringSet denied_tools;
    StringMap<StringMap<double>> max_tool_values;
    bool can_approve = false;
    std::optional<double> max_approval_amount;
    bool can_kill_switch = false;
    bool can_edit_policy = false;
    std::optional<double> daily_usd_cap;
};

inline EffectivePermissions resolve_permissions(
    const Policy& policy,
    const AgentProfile* agent,
    const std::optional<UserIdentity>& user)
{
    EffectivePermissions eff;
    if (agent != nullptr)
    {
        eff.agent_id = agent->id;
    }
    eff.user = user;

    StringSet agent_models;
    if (agent != nullptr && agent->allowed_models.has_value())
    {
        agent_models.insert(agent->allowed_models->begin(), agent->allowed_models->end());
    }
    else
    {
        for (const auto& [m, _] : policy.models)
        {
            agent_models.insert(m);
        }
    }

    StringSet agent_tools;
    if (agent != nullptr)
    {
        agent_tools.insert(agent->allowed_tools.begin(), agent->allowed_tools.end());
    }

    for (const auto& [tname, tcfg] : policy.tools)
    {
        if (!tcfg.max_values.empty())
        {
            eff.max_tool_values[tname] = tcfg.max_values;
        }
    }

    if (!user.has_value() || !policy.enterprise.enabled)
    {
        eff.allowed_models = std::move(agent_models);
        eff.allowed_tools = std::move(agent_tools);
        eff.clearance = user ? user->clearance : Clearance::Restricted;
        eff.can_approve = !user.has_value();
        eff.can_kill_switch = !user.has_value();
        eff.can_edit_policy = !user.has_value();
        return eff;
    }

    eff.roles = user->roles;
    std::vector<const RolePolicy*> matched_roles;
    for (const auto& r : user->roles)
    {
        if (auto it = policy.enterprise.roles.find(r); it != policy.enterprise.roles.end())
        {
            matched_roles.push_back(&it->second);
        }
    }

    // Unknown corporate role fails closed.
    if (matched_roles.empty())
    {
        eff.clearance = Clearance::Public;
        for (const auto& [t, _] : policy.tools)
        {
            eff.denied_tools.insert(t);
        }
        eff.max_approval_amount = 0.0;
        eff.daily_usd_cap = 0.0;
        return eff;
    }

    StringSet role_models;
    StringSet role_tools;
    Clearance max_role_clr = Clearance::Public;
    for (const RolePolicy* rc : matched_roles)
    {
        if (rc->allowed_models.has_value())
        {
            role_models.insert(rc->allowed_models->begin(), rc->allowed_models->end());
        }
        else
        {
            for (const auto& [m, _] : policy.models)
            {
                role_models.insert(m);
            }
        }
        role_tools.insert(rc->allowed_tools.begin(), rc->allowed_tools.end());
        eff.denied_tools.insert(rc->denied_tools.begin(), rc->denied_tools.end());
        if (rc->data_clearance > max_role_clr)
        {
            max_role_clr = rc->data_clearance;
        }
        eff.can_approve = eff.can_approve || rc->can_approve;
        eff.can_kill_switch = eff.can_kill_switch || rc->can_kill_switch;
        eff.can_edit_policy = eff.can_edit_policy || rc->can_edit_policy;
    }

    eff.clearance = (user->clearance < max_role_clr) ? user->clearance : max_role_clr;

    for (const auto& m : agent_models)
    {
        if (role_models.contains(m))
        {
            eff.allowed_models.insert(m);
        }
    }
    for (const auto& t : agent_tools)
    {
        if (role_tools.contains(t) && !eff.denied_tools.contains(t))
        {
            eff.allowed_tools.insert(t);
        }
    }

    StringMap<StringMap<double>> role_caps;
    for (const RolePolicy* rc : matched_roles)
    {
        for (const auto& [tname, ac] : rc->max_tool_values)
        {
            for (const auto& [arg, cap] : ac)
            {
                auto& target = role_caps[tname];
                if (auto it = target.find(arg); it != target.end())
                {
                    it->second = std::max(it->second, cap);
                }
                else
                {
                    target.emplace(arg, cap);
                }
            }
        }
    }
    for (const auto& [tname, ac] : role_caps)
    {
        for (const auto& [arg, cap] : ac)
        {
            auto& target = eff.max_tool_values[tname];
            if (auto it = target.find(arg); it != target.end())
            {
                it->second = std::min(it->second, cap);
            }
            else
            {
                target.emplace(arg, cap);
            }
        }
    }

    if (!eff.can_approve)
    {
        eff.max_approval_amount = 0.0;
    }
    else
    {
        bool unbounded = false;
        double best = 0.0;
        for (const RolePolicy* rc : matched_roles)
        {
            if (!rc->can_approve)
            {
                continue;
            }
            if (!rc->max_approval_amount.has_value())
            {
                unbounded = true;
                break;
            }
            best = std::max(best, *rc->max_approval_amount);
        }
        if (!unbounded)
        {
            eff.max_approval_amount = best;
        }
    }

    bool usd_unbounded = false;
    double best_usd = 0.0;
    for (const RolePolicy* rc : matched_roles)
    {
        if (!rc->daily_usd_cap.has_value())
        {
            usd_unbounded = true;
            break;
        }
        best_usd = std::max(best_usd, *rc->daily_usd_cap);
    }
    if (!usd_unbounded)
    {
        eff.daily_usd_cap = best_usd;
    }
    return eff;
}

inline std::vector<Finding> check_tool_rbac(
    const Policy& policy,
    const EffectivePermissions& eff,
    std::string_view tool_name,
    const std::optional<double>& amount_arg)
{
    std::vector<Finding> out;
    if (!eff.user.has_value() || !policy.enterprise.enabled)
    {
        return out;
    }

    if (eff.denied_tools.contains(tool_name) || !eff.allowed_tools.contains(tool_name))
    {
        out.push_back(Finding{
            "rbac.tool_denied", Action::Block, 1.0, std::nullopt, "rbac",
            eff.user->email,
            "User " + eff.user->email + " is not permitted to invoke tool '" + std::string(tool_name) + "'",
            "LLM06"
        });
        return out;
    }

    if (auto it = policy.tools.find(tool_name); it != policy.tools.end())
    {
        if (eff.clearance < it->second.min_clearance)
        {
            out.push_back(Finding{
                "rbac.clearance_denied", Action::Block, 1.0, std::nullopt, "rbac",
                eff.user->email,
                "Tool '" + std::string(tool_name) + "' requires higher data clearance",
                "LLM06"
            });
            return out;
        }
    }

    if (auto it = eff.max_tool_values.find(tool_name); it != eff.max_tool_values.end())
    {
        if (auto ait = it->second.find("amount"); ait != it->second.end())
        {
            if (!amount_arg.has_value() || !std::isfinite(*amount_arg) || *amount_arg > ait->second)
            {
                out.push_back(Finding{
                    "rbac.limit_exceeded", Action::Block, 1.0, std::nullopt, "rbac",
                    eff.user->email,
                    "Argument 'amount' exceeds role cap for " + eff.user->email,
                    "LLM06"
                });
            }
        }
    }
    return out;
}

} // namespace sealdesk
