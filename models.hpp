#pragma once

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace sealdesk
{

struct StringHash
{
    using is_transparent = void;

    std::size_t operator()(std::string_view sv) const noexcept
    {
        return std::hash<std::string_view>{}(sv);
    }
};

template <typename T>
using StringMap = std::unordered_map<std::string, T, StringHash, std::equal_to<>>;
using StringSet = std::unordered_set<std::string, StringHash, std::equal_to<>>;

enum class Action
{
    Allow = 0,
    Monitor = 1,
    Redact = 2,
    RequireApproval = 3,
    Block = 4
};

constexpr std::string_view to_string(Action action) noexcept
{
    switch (action)
    {
        case Action::Allow:           return "allow";
        case Action::Monitor:         return "monitor";
        case Action::Redact:          return "redact";
        case Action::RequireApproval: return "require_approval";
        case Action::Block:           return "block";
    }
    return "block";
}

constexpr Action strongest(std::span<const Action> actions) noexcept
{
    Action result = Action::Allow;
    for (Action a : actions)
    {
        if (a > result)
        {
            result = a;
        }
    }
    return result;
}

enum class Clearance
{
    Public = 0,
    Internal = 1,
    Confidential = 2,
    Restricted = 3
};

constexpr std::string_view to_string(Clearance c) noexcept
{
    switch (c)
    {
        case Clearance::Public:       return "public";
        case Clearance::Internal:     return "internal";
        case Clearance::Confidential: return "confidential";
        case Clearance::Restricted:   return "restricted";
    }
    return "public";
}

enum class Direction
{
    Input,
    Output,
    Both
};

constexpr bool applies_to(Direction rule, Direction actual) noexcept
{
    return rule == Direction::Both || rule == actual;
}

constexpr std::string_view to_string(Direction d) noexcept
{
    switch (d)
    {
        case Direction::Input:  return "input";
        case Direction::Output: return "output";
        case Direction::Both:   return "both";
    }
    return "both";
}

enum class JudgeStatus
{
    Skipped,
    Allow,
    Block
};

constexpr std::string_view to_string(JudgeStatus s) noexcept
{
    switch (s)
    {
        case JudgeStatus::Skipped: return "skipped";
        case JudgeStatus::Allow:   return "allow";
        case JudgeStatus::Block:   return "block";
    }
    return "skipped";
}

struct TextSpan
{
    std::size_t start = 0;
    std::size_t end = 0;
};

struct View
{
    std::string name;
    std::string text;
    bool maps_to_original = false;
};

struct Finding
{
    std::string control_id;
    Action action = Action::Block;
    double score = 1.0;
    std::optional<TextSpan> span;
    std::string via = "original";
    std::string evidence;
    std::string detail;
    std::string owasp;
};

struct JudgeDetail
{
    double risk = 0.0;
    std::string category = "safe";
    std::string model;
    double latency_ms = 0.0;
    double cost_usd = 0.0;
    std::string reason;
};

struct Decision
{
    Action action = Action::Allow;
    std::vector<Finding> findings;
    std::string text;
    double detect_ms = 0.0;
    double judge_ms = 0.0;
    JudgeStatus judge_status = JudgeStatus::Skipped;
    std::optional<JudgeDetail> judge_detail;

    const Finding* primary() const noexcept
    {
        if (findings.empty())
        {
            return nullptr;
        }

        const Finding* best = &findings.front();
        for (std::size_t i = 1; i < findings.size(); ++i)
        {
            const Finding& cur = findings[i];
            if (cur.action > best->action ||
                (cur.action == best->action && cur.score > best->score))
            {
                best = &cur;
            }
        }
        return best;
    }
};

struct UserIdentity
{
    std::string sub;
    std::string email;
    std::string name;
    std::vector<std::string> roles;
    std::string department;
    Clearance clearance = Clearance::Internal;
    std::string issuer;
};

struct Context
{
    std::string request_id;
    std::optional<std::string> agent_id;
    std::string session_id;
    std::string policy_hash;
    std::uint32_t policy_version = 0;
    Direction direction = Direction::Input;
    std::string source = "user";
    std::optional<std::string> tool_name;
    std::optional<UserIdentity> user;
};

inline std::string mask(std::string_view value, std::size_t keep = 2)
{
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front())) != 0)
    {
        value.remove_prefix(1);
    }
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back())) != 0)
    {
        value.remove_suffix(1);
    }

    if (value.size() <= keep * 2)
    {
        return std::string(value.size(), '*');
    }

    const std::size_t hidden = std::min<std::size_t>(value.size() - keep * 2, 12);
    std::string out;
    out.reserve(keep * 2 + hidden);
    out.append(value.substr(0, keep));
    out.append(hidden, '*');
    out.append(value.substr(value.size() - keep));
    return out;
}

} // namespace sealdesk
