#pragma once

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <span>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace sealdesk
{
    enum class Action : std::uint8_t //level of severity of the action to be taken on a finding
    {
        Allow = 0,
        Monitor = 1,
        Redact = 2,
        RequireApproval = 3,
        Block = 4,
    };

    
    constexpr int severity(Action a) noexcept
    {
        return static_cast<int>(a);
    }

    constexpr std::string_view to_string(Action a) noexcept
    {
        switch (a)
        {
            case Action::Allow:
                return "allow";

            case Action::Monitor:
                return "monitor";

            case Action::Redact:
                return "redact";

            case Action::RequireApproval:
                return "require_approval";

            case Action::Block:
                return "block";
        }
        return "block";
    }

    inline Action strongest(std::span<const Action> actions) noexcept
    {
        Action best = Action::Allow;
        for (Action a : actions)
        {
            if (severity(a) > severity(best))
            {
                best = a;
            }
        }
        return best; //worst action in term of severity
    }

    enum class Clearance : std::uint8_t //level of sensitivity of the information being handled
    {
        Public = 0,
        Internal = 1,
        Confidential = 2,
        Restricted = 3,
    };

    constexpr std::string_view to_string(Clearance c) noexcept
    {
        switch (c)
        {
            case Clearance::Public:
                return "public";

            case Clearance::Internal:
                return "internal";

            case Clearance::Confidential:
                return "confidential";

            case Clearance::Restricted:
                return "restricted";
        }
        return "public";
    }

    struct View //a view of a finding, which may be a subset of the original finding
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
        std::optional<std::size_t> start;
        std::optional<std::size_t> end;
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
        std::string judge_status = "skipped";
        std::optional<JudgeDetail> judge_detail;

        const Finding* primary() const noexcept
        {
            if (findings.empty())
            {
                return nullptr;
            }

            const Finding* best = &findings[0];
            for (std::size_t i = 1; i < findings.size(); ++i)
            {
                const auto& f = findings[i];
                if (severity(f.action) > severity(best->action) ||
                    (severity(f.action) == severity(best->action) && f.score > best->score))
                {
                    best = &f;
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
        int policy_version = 0;
        std::string direction = "input";
        std::string source = "user";
        std::optional <std::string> tool_name;
        std::optional<UserIdentity> user;
        std::unordered_map<std::string, std::string> extra;
    };

    

}
