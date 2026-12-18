#pragma once

#include "models.hpp"

#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace sealdesk
{

struct ControlCfg
{
    bool enabled = true;
    Action action = Action::Block;
    std::string direction = "both";
};

struct InjectionCfg : ControlCfg
{
    double block_threshold = 0.80;
    double review_threshold = 0.30;
    bool scan_tool_results = true;
};

struct PiiCfg : ControlCfg
{
    std::unordered_set<std::string> entities
    {
        "EMAIL", "PHONE", "PESEL", "NIP", "IBAN", "CREDIT_CARD",
    };
};

struct LoopCfg
{
    bool enabled = true;
    Action action = Action::Block;
    std::size_t max_identical = 3;
    double window_seconds = 120.0;
    std::size_t max_requests_per_session = 60;
};

struct FlowCfg
{
    bool enabled = true;
    std::size_t min_chars = 12;
    Action secret_to_egress = Action::Block;
    Action untrusted_value_as_target = Action::Block;
    Action untrusted_before_irreversible = Action::RequireApproval;
};

struct SemanticCfg
{
    bool enabled = true;
    std::string backend = "heuristic";
    double threshold = 0.70;
    Action action = Action::Block;
    std::vector<std::string> denied_topics
    {
        "material non-public information about listed companies",
        "personalised investment advice",
    };
};

struct ModelCfg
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

struct AgentCfg
{
    std::string id;
    std::string api_key;
    std::string description;
    std::optional<std::vector<std::string>> allowed_models;
    std::vector<std::string> allowed_tools;
    std::optional<Budget> budget;
};

struct ToolCfg
{
    std::vector<std::string> labels;
    bool egress = false;
    bool irreversible = false;
    Clearance min_clearance = Clearance::Public;
    std::vector<std::string> target_args;
    std::unordered_map<std::string, std::string> arg_patterns;
    std::unordered_map<std::string, double> max_values;
};

struct JwkRsa
{
    std::string kid;
    std::string n_b64u;
    std::string e_b64u;
};

struct SsoCfg
{
    std::string issuer = "sealdesk-sso";
    std::string audience = "sealdesk-gateway";
    int token_ttl_s = 3600;
    std::vector<JwkRsa> jwks;
};

struct RoleCfg
{
    std::string description;
    std::optional<std::vector<std::string>> allowed_models;
    std::vector<std::string> allowed_tools;
    std::vector<std::string> denied_tools;

    std::unordered_map<std::string, std::unordered_map<std::string, double>> max_tool_values;
    Clearance data_clearance = Clearance::Internal;
    bool can_approve = false;
    std::optional<double> max_approval_amount;
    bool can_kill_switch = false;
    bool can_edit_policy = false;
    std::optional<double> daily_usd_cap;
};

struct EnterpriseCfg
{
    bool enabled = true;
    bool require_user_identity = false;
    bool four_eyes_approval = true;
    SsoCfg sso;
    std::unordered_map<std::string, RoleCfg> roles;
    std::vector<UserIdentity> directory;
};
}