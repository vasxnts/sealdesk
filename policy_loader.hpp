#pragma once

#include "audit.hpp"
#include "json.hpp"
#include "models.hpp"
#include "policy.hpp"

#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace sealdesk
{

namespace detail
{

inline std::optional<Clearance> parse_clearance(std::string_view s)
{
    if (s == "public")       return Clearance::Public;
    if (s == "internal")     return Clearance::Internal;
    if (s == "confidential") return Clearance::Confidential;
    if (s == "restricted")   return Clearance::Restricted;
    return std::nullopt;
}

inline std::vector<std::string> to_string_vec(const json::Array& arr)
{
    std::vector<std::string> out;
    out.reserve(arr.size());
    for (const auto& elem : arr)
    {
        if (elem.is_string())
        {
            out.push_back(elem.as_string());
        }
    }
    return out;
}

} // namespace detail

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
    auto root = json::parse(text);
    if (!root || !root->is_object())
    {
        err = "invalid policy json";
        return std::nullopt;
    }

    Policy p = base;
    if (auto name = root->get_string("name"))
    {
        p.name = std::string(*name);
    }
    if (auto mode = root->get_string("mode"))
    {
        if (*mode == "enforce") p.mode = PolicyMode::Enforce;
        else if (*mode == "monitor") p.mode = PolicyMode::Monitor;
        else { err = "invalid mode (enforce or monitor)"; return std::nullopt; }
    }
    if (auto fm = root->get_string("fail_mode"))
    {
        if (*fm == "closed") p.fail_mode = FailMode::Closed;
        else if (*fm == "open") p.fail_mode = FailMode::Open;
        else { err = "invalid fail_mode (closed or open)"; return std::nullopt; }
    }
    if (auto v = root->get_bool("require_auth")) p.require_auth = *v;
    if (auto v = root->get_number("max_input_chars"); v && *v >= 64)
    {
        p.max_input_chars = static_cast<std::size_t>(*v);
    }
    if (auto v = root->get_number("approval_ttl_s"); v && *v >= 10)
    {
        p.approval_ttl_s = *v;
    }
    if (auto v = root->get_number("injection_block_threshold"); v && *v >= 0.0 && *v <= 1.0)
    {
        p.prompt_injection.block_threshold = *v;
    }
    if (auto v = root->get_number("injection_review_threshold"); v && *v >= 0.0 && *v <= 1.0)
    {
        p.prompt_injection.review_threshold = *v;
    }
    if (auto v = root->get_number("transfer_max_amount"); v && *v > 0.0)
    {
        p.tools["transfer_funds"].max_values["amount"] = *v;
    }
    if (auto v = root->get_number("max_identical_requests"); v && *v >= 1.0)
    {
        p.loop.max_identical = static_cast<std::size_t>(*v);
    }
    if (auto v = root->get_number("max_requests_per_session"); v && *v >= 1.0)
    {
        p.loop.max_requests_per_session = static_cast<std::size_t>(*v);
    }
    if (auto v = root->get_number("flow_min_chars"); v && *v >= 4.0)
    {
        p.flow.min_chars = static_cast<std::size_t>(*v);
    }
    if (auto pii_act = root->get_string("pii_action"))
    {
        if (auto a = detail::parse_action(*pii_act)) p.pii.action = *a;
    }
    if (auto canary = root->get_string("canary_token"); canary && !canary->empty())
    {
        p.canary_tokens = {std::string(*canary)};
    }
    if (auto arr = root->get_array("canary_tokens"))
    {
        auto toks = detail::to_string_vec(*arr);
        if (!toks.empty()) p.canary_tokens = std::move(toks);
    }
    if (auto arr = root->get_array("kill_switch"))
    {
        p.kill_switch.clear();
        for (const auto& id : detail::to_string_vec(*arr)) p.kill_switch.insert(id);
    }

    if (auto models = root->get_object("models"))
    {
        for (const auto& [mname, mv] : *models)
        {
            if (!mv.is_object()) continue;
            ModelSpec spec;
            if (auto u = mv.get_string("upstream")) spec.upstream = std::string(*u);
            if (auto in_p = mv.get_number("input_per_1m"); in_p && *in_p >= 0.0) spec.input_per_1m = *in_p;
            if (auto out_p = mv.get_number("output_per_1m"); out_p && *out_p >= 0.0) spec.output_per_1m = *out_p;
            p.models.insert_or_assign(mname, std::move(spec));
        }
    }

    if (auto agents = root->get_array("agents"))
    {
        std::vector<AgentProfile> loaded_agents;
        for (const auto& av : *agents)
        {
            if (!av.is_object()) continue;
            auto id = av.get_string("id");
            auto key = av.get_string("api_key");
            if (!id || id->empty() || !key || key->size() < 8)
            {
                err = "agent entry requires id and api_key (>= 8 chars)";
                return std::nullopt;
            }
            AgentProfile ap;
            ap.id = std::string(*id);
            ap.api_key = std::string(*key);
            ap.description = std::string(av.get_string("description").value_or(""));
            if (auto am = av.get_array("allowed_models"))
            {
                ap.allowed_models = detail::to_string_vec(*am);
            }
            if (auto at = av.get_array("allowed_tools"))
            {
                ap.allowed_tools = detail::to_string_vec(*at);
            }
            if (const auto* b = av.find("budget"); b && b->is_object())
            {
                Budget bud;
                if (auto v = b->get_number("usd_per_day"); v && *v >= 0.0)
                {
                    bud.usd_per_day = *v;
                }
                if (auto v = b->get_number("max_tokens_per_request"); v && *v > 0)
                {
                    bud.max_tokens_per_request = static_cast<int>(*v);
                }
                if (auto v = b->get_number("requests_per_minute"); v && *v > 0)
                {
                    bud.requests_per_minute = static_cast<int>(*v);
                }
                if (auto v = b->get_number("tokens_per_minute"); v && *v > 0)
                {
                    bud.tokens_per_minute = static_cast<int>(*v);
                }
                ap.budget = bud;
            }
            loaded_agents.push_back(std::move(ap));
        }
        if (!loaded_agents.empty()) p.agents = std::move(loaded_agents);
    }

    if (auto tools = root->get_object("tools"))
    {
        for (const auto& [tname, tv] : *tools)
        {
            if (!tv.is_object()) continue;
            ToolPolicy tp;
            if (auto labels = tv.get_array("labels")) tp.labels = detail::to_string_vec(*labels);
            if (auto eg = tv.get_bool("egress")) tp.egress = *eg;
            if (auto ir = tv.get_bool("irreversible")) tp.irreversible = *ir;
            if (auto clr = tv.get_string("min_clearance"))
            {
                if (auto parsed = detail::parse_clearance(*clr)) tp.min_clearance = *parsed;
                else { err = "invalid tool min_clearance"; return std::nullopt; }
            }
            if (auto ta = tv.get_array("target_args")) tp.target_args = detail::to_string_vec(*ta);
            if (auto ap = tv.get_object("arg_patterns"))
            {
                for (const auto& [k, v] : *ap)
                {
                    if (v.is_string()) tp.arg_patterns.insert_or_assign(k, v.as_string());
                }
            }
            if (auto mv = tv.get_object("max_values"))
            {
                for (const auto& [k, v] : *mv)
                {
                    if (v.is_number() && v.as_number() >= 0.0) tp.max_values.insert_or_assign(k, v.as_number());
                }
            }
            p.tools.insert_or_assign(tname, std::move(tp));
        }
    }

    if (auto roles = root->get_object("roles"))
    {
        for (const auto& [rname, rv] : *roles)
        {
            if (!rv.is_object()) continue;
            RolePolicy rp;
            rp.description = std::string(rv.get_string("description").value_or(""));
            if (auto am = rv.get_array("allowed_models")) rp.allowed_models = detail::to_string_vec(*am);
            if (auto at = rv.get_array("allowed_tools")) rp.allowed_tools = detail::to_string_vec(*at);
            if (auto dt = rv.get_array("denied_tools")) rp.denied_tools = detail::to_string_vec(*dt);
            if (auto clr = rv.get_string("data_clearance"))
            {
                if (auto parsed = detail::parse_clearance(*clr)) rp.data_clearance = *parsed;
                else { err = "invalid role data_clearance"; return std::nullopt; }
            }
            if (auto v = rv.get_bool("can_approve")) rp.can_approve = *v;
            if (auto v = rv.get_number("max_approval_amount"); v && *v >= 0.0) rp.max_approval_amount = *v;
            if (auto v = rv.get_bool("can_kill_switch")) rp.can_kill_switch = *v;
            if (auto v = rv.get_bool("can_edit_policy")) rp.can_edit_policy = *v;
            if (auto v = rv.get_number("daily_usd_cap"); v && *v >= 0.0) rp.daily_usd_cap = *v;
            p.enterprise.roles.insert_or_assign(rname, std::move(rp));
        }
    }

    p.hash = p.compute_hash();
    return p;
}

} // namespace sealdesk
