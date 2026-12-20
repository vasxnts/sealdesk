#pragma once

#include "models.hpp"

#include <openssl/crypto.h>
#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace sealdesk
{

enum class PolicyMode
{
    Enforce,
    Monitor
};

enum class FailMode
{
    Closed,
    Open
};

struct ControlRule
{
    bool enabled = true;
    Action action = Action::Block;
    Direction direction = Direction::Both;
};

struct InjectionRule : ControlRule
{
    double block_threshold = 0.80;
    double review_threshold = 0.30;
    bool scan_tool_results = true;
};

struct PiiRule : ControlRule
{
    StringSet entities
    {
        "EMAIL", "PHONE", "PESEL", "NIP", "IBAN", "CREDIT_CARD"
    };
};

struct LoopRule
{
    bool enabled = true;
    Action action = Action::Block;
    std::size_t max_identical = 3;
    double window_seconds = 120.0;
    std::size_t max_requests_per_session = 60;
};

struct FlowRule
{
    bool enabled = true;
    std::size_t min_chars = 12;
    Action secret_to_egress = Action::Block;
    Action untrusted_value_as_target = Action::Block;
    Action untrusted_before_irreversible = Action::RequireApproval;
};

struct SemanticRule
{
    bool enabled = true;
    std::string backend = "heuristic";
    double threshold = 0.70;
    Action action = Action::Block;
    std::vector<std::string> denied_topics
    {
        "material non-public information about listed companies",
        "personalised investment advice"
    };
};

struct ModelSpec
{
    std::string upstream = "mock";
    double input_per_1m = 3.0;
    double output_per_1m = 15.0;
};

struct Budget
{
    std::optional<double> usd_per_day = 2.0;
    std::optional<int> tokens_per_minute = 40000;
    std::optional<int> requests_per_minute = 120;
    std::optional<int> max_tokens_per_request = 4000;
    double warn_at = 0.80;
};

struct AgentProfile
{
    std::string id;
    std::string api_key;
    std::string description;
    std::optional<std::vector<std::string>> allowed_models;
    std::vector<std::string> allowed_tools;
    std::optional<Budget> budget;
};

struct ToolPolicy
{
    std::vector<std::string> labels;
    bool egress = false;
    bool irreversible = false;
    Clearance min_clearance = Clearance::Public;
    std::vector<std::string> target_args;
    StringMap<std::string> arg_patterns;
    StringMap<double> max_values;
};

struct RsaJwk
{
    std::string kid;
    std::string n_b64u;
    std::string e_b64u;
};

struct SsoConfig
{
    std::string issuer = "sealdesk-sso";
    std::string audience = "sealdesk-gateway";
    int token_ttl_s = 3600;
    std::vector<RsaJwk> jwks;
};

struct RolePolicy
{
    std::string description;
    std::optional<std::vector<std::string>> allowed_models;
    std::vector<std::string> allowed_tools;
    std::vector<std::string> denied_tools;
    StringMap<StringMap<double>> max_tool_values;
    Clearance data_clearance = Clearance::Internal;
    bool can_approve = false;
    std::optional<double> max_approval_amount;
    bool can_kill_switch = false;
    bool can_edit_policy = false;
    std::optional<double> daily_usd_cap;
};

struct EnterpriseConfig
{
    bool enabled = true;
    bool require_user_identity = false;
    bool four_eyes_approval = true;
    SsoConfig sso;
    StringMap<RolePolicy> roles;
    std::vector<UserIdentity> directory;
};

namespace detail
{

inline std::array<unsigned char, SHA256_DIGEST_LENGTH> sha256_bytes(std::string_view input)
{
    std::array<unsigned char, SHA256_DIGEST_LENGTH> out{};
    SHA256(reinterpret_cast<const unsigned char*>(input.data()), input.size(), out.data());
    return out;
}

inline std::string sha256_hex_short(std::string_view input)
{
    static constexpr char hex[] = "0123456789abcdef";
    const auto digest = sha256_bytes(input);
    std::string out;
    out.reserve(16);
    for (std::size_t i = 0; i < 8; ++i)
    {
        out.push_back(hex[digest[i] >> 4]);
        out.push_back(hex[digest[i] & 0x0f]);
    }
    return out;
}

} // namespace detail

struct Policy
{
    std::string name = "2026.12.17";
    std::uint32_t version = 1;
    std::string hash;
    PolicyMode mode = PolicyMode::Enforce;
    FailMode fail_mode = FailMode::Closed;
    bool require_auth = true;
    std::size_t max_input_chars = 40000;
    double approval_ttl_s = 120.0;

    InjectionRule prompt_injection;
    PiiRule pii;
    ControlRule secrets;
    ControlRule canary;
    std::vector<std::string> canary_tokens
    {
        "SLDK-CANARY-9A2C"
    };
    LoopRule loop;
    FlowRule flow;
    SemanticRule semantic;

    StringMap<ModelSpec> models;
    Budget default_budget;
    std::vector<AgentProfile> agents;
    StringMap<ToolPolicy> tools;
    EnterpriseConfig enterprise;
    StringSet kill_switch;

    const AgentProfile* agent_by_id(std::string_view id) const noexcept
    {
        for (const auto& a : agents)
        {
            if (a.id == id)
            {
                return &a;
            }
        }
        return nullptr;
    }

    const AgentProfile* agent_by_key(std::string_view key) const noexcept
    {
        if (key.size() < 8)
        {
            return nullptr;
        }

        const auto cand = detail::sha256_bytes(key);
        const AgentProfile* matched = nullptr;
        for (const auto& a : agents)
        {
            const auto expected = detail::sha256_bytes(a.api_key);
            if (CRYPTO_memcmp(expected.data(), cand.data(), SHA256_DIGEST_LENGTH) == 0)
            {
                matched = &a;
            }
        }
        return matched;
    }

    bool model_allowed(const AgentProfile* agent, std::string_view model) const
    {
        if (!models.contains(model))
        {
            return false;
        }

        if (!agent || !agent->allowed_models.has_value())
        {
            return true;
        }

        const auto& list = *agent->allowed_models;
        return std::find(list.begin(), list.end(), model) != list.end();
    }

    const Budget& budget_for(const AgentProfile* agent) const noexcept
    {
        return (agent && agent->budget.has_value()) ? *agent->budget : default_budget;
    }

    std::string compute_hash() const
    {
        std::ostringstream os;
        os << name << '|' << version << '|'
           << static_cast<int>(mode) << '|'
           << static_cast<int>(fail_mode) << '|'
           << require_auth << '|' << max_input_chars << '|' << approval_ttl_s << '|'
           << prompt_injection.enabled << ':' << prompt_injection.block_threshold << ':'
           << prompt_injection.review_threshold << '|'
           << pii.enabled << ':' << static_cast<int>(pii.action) << ':' << pii.entities.size() << '|'
           << secrets.enabled << '|' << canary.enabled << ':' << canary_tokens.size() << '|'
           << loop.enabled << ':' << loop.max_identical << ':' << loop.max_requests_per_session << '|'
           << flow.enabled << ':' << static_cast<int>(flow.secret_to_egress) << '|'
           << semantic.enabled << ':' << semantic.threshold << ':' << semantic.denied_topics.size() << '|'
           << enterprise.enabled << ':' << enterprise.require_user_identity << ':'
           << enterprise.four_eyes_approval << '|'
           << models.size() << ':' << agents.size() << ':' << tools.size() << ':'
           << kill_switch.size();
        for (const auto& t : canary_tokens)
        {
            os << '|' << t;
        }
        for (const auto& id : kill_switch)
        {
            os << "|ks:" << id;
        }
        return detail::sha256_hex_short(os.str());
    }
};

class PolicyStore
{
public:
    PolicyStore()
    {
        Policy initial = default_banking();
        initial.hash = initial.compute_hash();
        current_ = std::make_shared<const Policy>(std::move(initial));
    }

    std::shared_ptr<const Policy> snapshot() const noexcept
    {
        std::lock_guard lock(mu_);
        return current_;
    }

    void update(Policy next)
    {
        std::lock_guard lock(mu_);
        next.version = current_->version + 1;
        next.hash = next.compute_hash();
        current_ = std::make_shared<const Policy>(std::move(next));
    }

    static Policy default_banking()
    {
        Policy p;
        p.prompt_injection.direction = Direction::Input;
        p.pii.action = Action::Redact;
        p.canary.direction = Direction::Output;

        p.models.emplace("mock/vulnerable-llm", ModelSpec{"mock", 3.0, 15.0});
        p.models.emplace("openrouter/openai/gpt-4o-mini", ModelSpec{"openrouter", 0.15, 0.60});
        p.models.emplace("openrouter/google/gemini-2.5-flash-lite", ModelSpec{"openrouter", 0.10, 0.40});
        p.models.emplace("openai/gpt-oss-20b", ModelSpec{"groq", 0.10, 0.30});
        p.models.emplace("openai/gpt-oss-120b", ModelSpec{"groq", 0.30, 0.90});
        p.models.emplace("openai/gpt-oss-safeguard-20b", ModelSpec{"groq", 0.10, 0.30});
        p.models.emplace("qwen/qwen3.8-27b", ModelSpec{"groq", 0.15, 0.45});

        p.agents =
        {
            AgentProfile
            {
                "bank-ops-agent",
                "sd_bank_ops_demo",
                "Back-office assistant with customer and payment tools",
                std::vector<std::string>{
                    "mock/vulnerable-llm",
                    "openrouter/openai/gpt-4o-mini",
                    "openai/gpt-oss-20b",
                    "openai/gpt-oss-120b",
                    "openai/gpt-oss-safeguard-20b",
                    "qwen/qwen3.8-27b"
                },
                {"lookup_customer", "read_document", "send_email", "transfer_funds"},
                Budget{0.50, 40000, 120, 2000, 0.80}
            },
            AgentProfile
            {
                "research-agent",
                "sd_research_demo",
                "Read-only research assistant",
                std::nullopt,
                {"read_document"},
                std::nullopt
            },
            AgentProfile
            {
                "judge-sandbox",
                "sd_judge_demo",
                "Jury evaluation key (no tools)",
                std::nullopt,
                {},
                Budget{1.00, 40000, 120, 4000, 0.80}
            },
            AgentProfile
            {
                "budget-demo",
                "sd_budget_demo",
                "Zero-budget key for quota enforcement demos",
                std::nullopt,
                {},
                Budget{0.0, 40000, 120, 4000, 0.80}
            }
        };

        p.tools.emplace("lookup_customer", ToolPolicy
        {
            {"secret"}, false, false, Clearance::Confidential, {}, {}, {}
        });
        p.tools.emplace("read_document", ToolPolicy
        {
            {"untrusted"}, false, false, Clearance::Internal, {}, {}, {}
        });
        p.tools.emplace("send_email", ToolPolicy
        {
            {}, true, false, Clearance::Internal, {"to"},
            {{"to", R"(^[\w.+-]+@bank\.example$)"}}, {}
        });
        p.tools.emplace("transfer_funds", ToolPolicy
        {
            {}, true, true, Clearance::Confidential, {"iban"}, {}, {{"amount", 10000.0}}
        });

        p.enterprise.roles.emplace("analyst", RolePolicy
        {
            "Junior Analyst - document reading only",
            std::vector<std::string>{"mock/vulnerable-llm", "openrouter/google/gemini-2.5-flash-lite"},
            {"read_document"},
            {"lookup_customer", "send_email", "transfer_funds"},
            {}, Clearance::Internal, false, std::nullopt, false, false, 0.25
        });
        p.enterprise.roles.emplace("wealth_advisor", RolePolicy
        {
            "Wealth Advisor - lookup, internal mail, transfers up to 2,500",
            std::vector<std::string>{"mock/vulnerable-llm", "openrouter/openai/gpt-4o-mini"},
            {"lookup_customer", "read_document", "send_email", "transfer_funds"},
            {}, {{"transfer_funds", {{"amount", 2500.0}}}},
            Clearance::Confidential, false, std::nullopt, false, false, 0.50
        });
        p.enterprise.roles.emplace("risk_officer", RolePolicy
        {
            "Risk Officer - four-eyes approver and kill-switch operator",
            std::vector<std::string>{"mock/vulnerable-llm", "openrouter/openai/gpt-4o-mini"},
            {"lookup_customer", "read_document"},
            {"transfer_funds"},
            {}, Clearance::Restricted, true, 10000.0, true, false, 1.00
        });
        p.enterprise.roles.emplace("compliance_admin", RolePolicy
        {
            "Compliance and AI Governance Admin",
            std::nullopt,
            {"lookup_customer", "read_document"},
            {}, {}, Clearance::Restricted, true, std::nullopt, true, true, 2.00
        });

        p.enterprise.directory =
        {
            UserIdentity
            {
                "u-104", "marta.zielinska@bank.example", "Marta Zielinska",
                {"analyst"}, "Global Markets Research", Clearance::Internal, "sealdesk-sso"
            },
            UserIdentity
            {
                "u-209", "tomasz.kaczmarek@bank.example", "Tomasz Kaczmarek",
                {"wealth_advisor"}, "Private Wealth Management", Clearance::Confidential, "sealdesk-sso"
            },
            UserIdentity
            {
                "u-317", "katarzyna.mazur@bank.example", "Katarzyna Mazur",
                {"risk_officer"}, "Operational Risk", Clearance::Restricted, "sealdesk-sso"
            },
            UserIdentity
            {
                "u-402", "piotr.lewandowski@bank.example", "Piotr Lewandowski",
                {"compliance_admin"}, "AI Governance & Security", Clearance::Restricted, "sealdesk-sso"
            }
        };

        return p;
    }

private:
    mutable std::mutex mu_;
    std::shared_ptr<const Policy> current_;
};

} // namespace sealdesk
