#pragma once

#include "identity.hpp"
#include "policy.hpp"

#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>

namespace sealdesk
{

inline std::optional<Policy> load_policy_file(
    const std::filesystem::path& path,
    const Policy& base,
    std::string& err)
{
    std::ifstream in(path);
    if (!in)
    {
        err = "cannot open policy file";
        return std::nullopt;
    }
    std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    auto obj = detail::parse_jwt_object(text);
    if (!obj)
    {
        err = "invalid policy json";
        return std::nullopt;
    }

    Policy p = base;
    if (auto name = detail::find_str(obj->strings, "name"))
    {
        p.name = std::string(*name);
    }
    if (auto mode = detail::find_str(obj->strings, "mode"))
    {
        if (*mode == "enforce") p.mode = PolicyMode::Enforce;
        else if (*mode == "monitor") p.mode = PolicyMode::Monitor;
        else
        {
            err = "invalid mode (enforce or monitor)";
            return std::nullopt;
        }
    }
    if (auto fm = detail::find_str(obj->strings, "fail_mode"))
    {
        if (*fm == "closed") p.fail_mode = FailMode::Closed;
        else if (*fm == "open") p.fail_mode = FailMode::Open;
        else
        {
            err = "invalid fail_mode (closed or open)";
            return std::nullopt;
        }
    }
    if (auto v = detail::find_num(obj->numbers, "max_input_chars"); v && *v >= 64)
    {
        p.max_input_chars = static_cast<std::size_t>(*v);
    }
    if (auto v = detail::find_num(obj->numbers, "approval_ttl_s"); v && *v >= 10)
    {
        p.approval_ttl_s = *v;
    }
    if (auto v = detail::find_num(obj->numbers, "injection_block_threshold"); v && *v >= 0.0 && *v <= 1.0)
    {
        p.prompt_injection.block_threshold = *v;
    }
    if (auto v = detail::find_num(obj->numbers, "injection_review_threshold"); v && *v >= 0.0 && *v <= 1.0)
    {
        p.prompt_injection.review_threshold = *v;
    }
    if (auto v = detail::find_num(obj->numbers, "transfer_max_amount"); v && *v > 0.0)
    {
        p.tools["transfer_funds"].max_values["amount"] = *v;
    }
    if (auto v = detail::find_num(obj->numbers, "max_identical_requests"); v && *v >= 1.0)
    {
        p.loop.max_identical = static_cast<std::size_t>(*v);
    }
    if (auto v = detail::find_num(obj->numbers, "max_requests_per_session"); v && *v >= 1.0)
    {
        p.loop.max_requests_per_session = static_cast<std::size_t>(*v);
    }
    if (auto v = detail::find_num(obj->numbers, "flow_min_chars"); v && *v >= 4.0)
    {
        p.flow.min_chars = static_cast<std::size_t>(*v);
    }
    if (auto pii_act = detail::find_str(obj->strings, "pii_action"))
    {
        if (auto a = detail::parse_action(*pii_act))
        {
            p.pii.action = *a;
        }
    }
    if (auto canary = detail::find_str(obj->strings, "canary_token"); canary && !canary->empty())
    {
        p.canary_tokens = {std::string(*canary)};
    }

    p.hash = p.compute_hash();
    return p;
}

} // namespace sealdesk
