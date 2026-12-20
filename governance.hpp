#pragma once

#include "audit.hpp"
#include "identity.hpp"
#include "models.hpp"
#include "policy.hpp"

#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace sealdesk
{

enum class ApprovalStatus
{
    Pending,
    Approved,
    Denied,
    Consumed,
    Expired
};

constexpr std::string_view to_string(ApprovalStatus s) noexcept
{
    switch (s)
    {
        case ApprovalStatus::Pending:  return "pending";
        case ApprovalStatus::Approved: return "approved";
        case ApprovalStatus::Denied:   return "denied";
        case ApprovalStatus::Consumed: return "consumed";
        case ApprovalStatus::Expired:  return "expired";
    }
    return "expired";
}

inline std::optional<ApprovalStatus> parse_approval_status(std::string_view s)
{
    if (s == "pending")  return ApprovalStatus::Pending;
    if (s == "approved") return ApprovalStatus::Approved;
    if (s == "denied")   return ApprovalStatus::Denied;
    if (s == "consumed") return ApprovalStatus::Consumed;
    if (s == "expired")  return ApprovalStatus::Expired;
    return std::nullopt;
}

struct ApprovalRecord
{
    std::string id;
    ApprovalStatus status = ApprovalStatus::Pending;
    std::string agent_id;
    std::string tool;
    std::string args_hash;
    std::string policy_hash;
    std::string requested_by;
    std::string who;
    std::optional<double> amount;
    double created_at = 0.0;
    double expires_at = 0.0;
};

class ApprovalStore
{
public:
    explicit ApprovalStore(std::filesystem::path path)
        : path_(std::move(path))
    {
        if (path_.has_parent_path())
        {
            std::filesystem::create_directories(path_.parent_path());
        }
        replay_();
    }

    ApprovalRecord create(
        std::string agent_id,
        std::string tool,
        std::string canonical_args,
        std::string policy_hash,
        double ttl_s,
        std::string requested_by = "",
        std::optional<double> amount = std::nullopt)
    {
        std::lock_guard lock(mu_);
        const double now = now_s_();
        ApprovalRecord r
        {
            random_hex_(16),
            ApprovalStatus::Pending,
            std::move(agent_id),
            std::move(tool),
            sha256_hex_(canonical_args),
            std::move(policy_hash),
            std::move(requested_by),
            "",
            amount,
            now,
            now + ttl_s
        };
        records_[r.id] = r;
        persist_(r);
        return r;
    }

    ApprovalRecord decide(const std::string& id, bool approve, std::string who, bool four_eyes)
    {
        std::lock_guard lock(mu_);
        auto it = records_.find(id);
        if (it == records_.end())
        {
            throw std::out_of_range("unknown approval");
        }
        expire_(it->second);
        if (it->second.status != ApprovalStatus::Pending)
        {
            throw std::runtime_error("approval is no longer pending");
        }

        auto norm = [](std::string s)
        {
            if (auto pos = s.find(" ("); pos != std::string::npos)
            {
                s.resize(pos);
            }
            for (char& c : s)
            {
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            }
            return s;
        };

        if (four_eyes && approve && !it->second.requested_by.empty() &&
            norm(it->second.requested_by) == norm(who))
        {
            throw std::logic_error("four-eyes violation: requester cannot approve own action");
        }

        it->second.status = approve ? ApprovalStatus::Approved : ApprovalStatus::Denied;
        it->second.who = std::move(who);
        persist_(it->second);
        return it->second;
    }

    bool consume(
        const std::string& id,
        std::string_view agent_id,
        std::string_view tool,
        std::string_view canonical_args,
        std::string_view policy_hash)
    {
        std::lock_guard lock(mu_);
        auto it = records_.find(id);
        if (it == records_.end())
        {
            return false;
        }
        expire_(it->second);
        if (it->second.status != ApprovalStatus::Approved ||
            it->second.agent_id != agent_id ||
            it->second.tool != tool ||
            it->second.policy_hash != policy_hash ||
            it->second.args_hash != sha256_hex_(canonical_args))
        {
            return false;
        }
        it->second.status = ApprovalStatus::Consumed;
        persist_(it->second);
        return true;
    }

    std::optional<ApprovalRecord> get(const std::string& id)
    {
        std::lock_guard lock(mu_);
        auto it = records_.find(id);
        if (it == records_.end())
        {
            return std::nullopt;
        }
        expire_(it->second);
        return it->second;
    }

    std::vector<ApprovalRecord> list(std::optional<ApprovalStatus> filter = std::nullopt)
    {
        std::lock_guard lock(mu_);
        std::vector<ApprovalRecord> out;
        for (auto& [_, r] : records_)
        {
            expire_(r);
            if (!filter.has_value() || r.status == *filter)
            {
                out.push_back(r);
            }
        }
        return out;
    }

private:
    static double now_s_()
    {
        return std::chrono::duration<double>(
                   std::chrono::system_clock::now().time_since_epoch())
                   .count();
    }

    static std::string sha256_hex_(std::string_view s)
    {
        const auto d = detail::sha256_bytes(s);
        return detail::hex_encode({d.data(), d.size()});
    }

    static std::string random_hex_(std::size_t n_bytes)
    {
        std::vector<std::uint8_t> buf(n_bytes);
        if (RAND_bytes(buf.data(), static_cast<int>(buf.size())) != 1)
        {
            throw std::runtime_error("CSPRNG failed");
        }
        return detail::hex_encode(buf);
    }

    void expire_(ApprovalRecord& r)
    {
        if ((r.status == ApprovalStatus::Pending || r.status == ApprovalStatus::Approved) &&
            now_s_() >= r.expires_at)
        {
            r.status = ApprovalStatus::Expired;
            persist_(r);
        }
    }

    void persist_(const ApprovalRecord& r)
    {
        std::ofstream out(path_, std::ios::app);
        std::ostringstream os;
        os << std::setprecision(17)
           << "{\"id\":" << detail::json_escape(r.id)
           << ",\"status\":" << detail::json_escape(to_string(r.status))
           << ",\"agent_id\":" << detail::json_escape(r.agent_id)
           << ",\"tool\":" << detail::json_escape(r.tool)
           << ",\"args_hash\":" << detail::json_escape(r.args_hash)
           << ",\"policy_hash\":" << detail::json_escape(r.policy_hash)
           << ",\"requested_by\":" << detail::json_escape(r.requested_by)
           << ",\"who\":" << detail::json_escape(r.who)
           << ",\"created_at\":" << r.created_at
           << ",\"expires_at\":" << r.expires_at;
        if (r.amount.has_value())
        {
            os << ",\"amount\":" << *r.amount;
        }
        os << "}\n";
        out << os.str();
    }

    void replay_()
    {
        std::ifstream in(path_);
        if (!in)
        {
            return;
        }
        std::string line;
        while (std::getline(in, line))
        {
            if (line.empty())
            {
                continue;
            }
            auto obj = detail::parse_jwt_object(line);
            if (!obj)
            {
                continue;
            }
            auto id = detail::find_str(obj->strings, "id");
            auto st_str = detail::find_str(obj->strings, "status");
            if (!id || !st_str)
            {
                continue;
            }
            auto st = parse_approval_status(*st_str);
            if (!st)
            {
                continue;
            }

            ApprovalRecord r;
            r.id = std::string(*id);
            r.status = *st;
            r.agent_id = std::string(detail::find_str(obj->strings, "agent_id").value_or(""));
            r.tool = std::string(detail::find_str(obj->strings, "tool").value_or(""));
            r.args_hash = std::string(detail::find_str(obj->strings, "args_hash").value_or(""));
            r.policy_hash = std::string(detail::find_str(obj->strings, "policy_hash").value_or(""));
            r.requested_by = std::string(detail::find_str(obj->strings, "requested_by").value_or(""));
            r.who = std::string(detail::find_str(obj->strings, "who").value_or(""));
            r.created_at = detail::find_num(obj->numbers, "created_at").value_or(0.0);
            r.expires_at = detail::find_num(obj->numbers, "expires_at").value_or(0.0);
            r.amount = detail::find_num(obj->numbers, "amount");
            records_[r.id] = std::move(r);
        }
    }

    std::filesystem::path path_;
    std::mutex mu_;
    StringMap<ApprovalRecord> records_;
};

class LoopGuard
{
public:
    std::optional<Finding> check(
        std::string_view agent_id,
        std::string_view session_id,
        std::string_view fingerprint,
        const LoopRule& cfg)
    {
        if (!cfg.enabled)
        {
            return std::nullopt;
        }

        std::lock_guard lock(mu_);
        std::string key;
        key.reserve(agent_id.size() + 1 + session_id.size());
        key.append(agent_id);
        key.push_back('|');
        key.append(session_id);

        auto& count = counts_[key];
        if (count >= cfg.max_requests_per_session)
        {
            return Finding{
                "loop.session_limit", cfg.action, 1.0, std::nullopt,
                "loop", "", "Session request limit reached", "LLM10"
            };
        }
        ++count;

        const double now = std::chrono::duration<double>(
                               std::chrono::steady_clock::now().time_since_epoch())
                               .count();
        auto& q = window_[key];
        while (!q.empty() && q.front().first <= now - cfg.window_seconds)
        {
            q.pop_front();
        }
        q.emplace_back(now, std::string(fingerprint));

        std::size_t hits = 0;
        for (const auto& [_, fp] : q)
        {
            if (fp == fingerprint)
            {
                ++hits;
            }
        }
        if (hits > cfg.max_identical)
        {
            return Finding{
                "loop.repeat", cfg.action, 1.0, std::nullopt,
                "loop", "", "Identical request limit exceeded in sliding window", "LLM10"
            };
        }
        return std::nullopt;
    }

private:
    std::mutex mu_;
    StringMap<std::size_t> counts_;
    StringMap<std::deque<std::pair<double, std::string>>> window_;
};

class Ledger
{
public:
    struct Usage
    {
        double usd_used = 0.0;
        int rpm = 0;
        int tpm = 0;
    };

    Ledger() = default;

    explicit Ledger(std::filesystem::path path)
        : path_(std::move(path))
    {
        if (path_.has_parent_path())
        {
            std::filesystem::create_directories(path_.parent_path());
        }
        replay_();
    }

    std::pair<bool, std::vector<Finding>> reserve(
        const std::string& principal,
        const Budget& budget,
        const ModelSpec& model,
        int est_in_tokens,
        int max_out_tokens)
    {
        std::lock_guard lock(mu_);
        const double now = std::chrono::duration<double>(
                               std::chrono::steady_clock::now().time_since_epoch())
                               .count();

        auto& rec = entries_[principal];
        prune_minute_(rec, now);

        const double cost =
            (est_in_tokens * model.input_per_1m + max_out_tokens * model.output_per_1m) / 1e6;
        const int total_tok = est_in_tokens + max_out_tokens;

        std::vector<Finding> fs;
        if (budget.max_tokens_per_request.has_value() && total_tok > *budget.max_tokens_per_request)
        {
            fs.push_back(Finding{
                "budget.max_tokens", Action::Block, 1.0, std::nullopt,
                "budget", "", "Request token bound exceeded", "LLM10"
            });
        }
        if (budget.usd_per_day.has_value() &&
            (*budget.usd_per_day == 0.0 || rec.usd_used + cost > *budget.usd_per_day))
        {
            fs.push_back(Finding{
                "budget.usd", Action::Block, 1.0, std::nullopt,
                "budget", "", "Daily USD budget exceeded", "LLM10"
            });
        }
        if (budget.requests_per_minute.has_value() &&
            static_cast<int>(rec.minute_events.size()) + 1 > *budget.requests_per_minute)
        {
            fs.push_back(Finding{
                "budget.rpm", Action::Block, 1.0, std::nullopt,
                "budget", "", "Requests-per-minute limit exceeded", "LLM10"
            });
        }
        if (budget.tokens_per_minute.has_value() &&
            rec.minute_tokens + total_tok > *budget.tokens_per_minute)
        {
            fs.push_back(Finding{
                "budget.tpm", Action::Block, 1.0, std::nullopt,
                "budget", "", "Tokens-per-minute limit exceeded", "LLM10"
            });
        }

        if (!fs.empty())
        {
            return {false, std::move(fs)};
        }

        rec.usd_used += cost;
        rec.minute_events.emplace_back(now, total_tok);
        rec.minute_tokens += total_tok;
        persist_(principal, cost);
        return {true, fs};
    }

    Usage usage(std::string_view principal) const
    {
        std::lock_guard lock(mu_);
        auto it = entries_.find(principal);
        if (it == entries_.end())
        {
            return {};
        }
        return Usage{
            it->second.usd_used,
            static_cast<int>(it->second.minute_events.size()),
            it->second.minute_tokens
        };
    }

private:
    struct Entry
    {
        double usd_used = 0.0;
        int minute_tokens = 0;
        std::deque<std::pair<double, int>> minute_events;
    };

    static void prune_minute_(Entry& e, double now)
    {
        while (!e.minute_events.empty() && e.minute_events.front().first <= now - 60.0)
        {
            e.minute_tokens -= e.minute_events.front().second;
            e.minute_events.pop_front();
        }
    }

    void persist_(std::string_view principal, double cost) const
    {
        if (path_.empty())
        {
            return;
        }
        std::ofstream out(path_, std::ios::app);
        out << std::setprecision(17)
            << "{\"principal\":" << detail::json_escape(principal)
            << ",\"cost\":" << cost << "}\n";
    }

    void replay_()
    {
        if (path_.empty())
        {
            return;
        }
        std::ifstream in(path_);
        if (!in)
        {
            return;
        }
        std::string line;
        while (std::getline(in, line))
        {
            auto obj = detail::parse_jwt_object(line);
            if (!obj) continue;
            auto p = detail::find_str(obj->strings, "principal");
            auto c = detail::find_num(obj->numbers, "cost");
            if (p && c && *c >= 0.0)
            {
                entries_[std::string(*p)].usd_used += *c;
            }
        }
    }

    std::filesystem::path path_;
    mutable std::mutex mu_;
    StringMap<Entry> entries_;
};

class TaintStore
{
public:
    TaintStore() = default;

    explicit TaintStore(std::filesystem::path path)
        : path_(std::move(path))
    {
        if (path_.has_parent_path())
        {
            std::filesystem::create_directories(path_.parent_path());
        }
        replay_();
    }

    void add(
        const std::string& principal,
        const std::vector<std::string>& labels,
        std::string_view content,
        std::size_t min_chars = 8)
    {
        std::lock_guard lock(mu_);
        auto& st = state_[principal];
        for (const auto& l : labels)
        {
            if (st.labels.insert(l).second)
            {
                persist_label_(principal, l);
            }
        }

        if (std::find(labels.begin(), labels.end(), "secret") != labels.end())
        {
            std::string cur;
            for (unsigned char c : content)
            {
                if (std::isalnum(c) != 0)
                {
                    cur.push_back(static_cast<char>(std::tolower(c)));
                }
                else
                {
                    if (cur.size() >= min_chars && st.secret_tokens.insert(cur).second)
                    {
                        persist_secret_(principal, cur);
                    }
                    cur.clear();
                }
            }
            if (cur.size() >= min_chars && st.secret_tokens.insert(cur).second)
            {
                persist_secret_(principal, cur);
            }
        }
    }

    std::vector<Finding> check_egress(
        std::string_view principal,
        const ToolPolicy& tool,
        std::string_view canonical_args,
        const FlowRule& flow) const
    {
        std::vector<Finding> out;
        if (!flow.enabled)
        {
            return out;
        }

        std::lock_guard lock(mu_);
        auto it = state_.find(principal);
        if (it == state_.end())
        {
            return out;
        }

        if (tool.egress && !it->second.secret_tokens.empty())
        {
            std::string alnum;
            alnum.reserve(canonical_args.size());
            for (unsigned char c : canonical_args)
            {
                if (std::isalnum(c) != 0)
                {
                    alnum.push_back(static_cast<char>(std::tolower(c)));
                }
            }
            for (const auto& tok : it->second.secret_tokens)
            {
                if (alnum.find(tok) != std::string::npos)
                {
                    out.push_back(Finding{
                        "flow.secret_egress", flow.secret_to_egress, 1.0,
                        std::nullopt, "flow", "",
                        "Secret tool output cannot leave through an egress tool", "LLM06"
                    });
                    break;
                }
            }
        }

        if (tool.irreversible && it->second.labels.contains("untrusted"))
        {
            out.push_back(Finding{
                "flow.untrusted_before_irreversible", flow.untrusted_before_irreversible, 1.0,
                std::nullopt, "flow", "",
                "Untrusted document content precedes an irreversible tool call", "LLM06"
            });
        }
        return out;
    }

private:
    struct State
    {
        StringSet labels;
        StringSet secret_tokens;
    };

    void persist_label_(std::string_view principal, std::string_view label) const
    {
        if (path_.empty()) return;
        std::ofstream out(path_, std::ios::app);
        out << "{\"principal\":" << detail::json_escape(principal)
            << ",\"label\":" << detail::json_escape(label) << "}\n";
    }

    void persist_secret_(std::string_view principal, std::string_view token) const
    {
        if (path_.empty()) return;
        std::ofstream out(path_, std::ios::app);
        out << "{\"principal\":" << detail::json_escape(principal)
            << ",\"secret\":" << detail::json_escape(token) << "}\n";
    }

    void replay_()
    {
        if (path_.empty()) return;
        std::ifstream in(path_);
        if (!in) return;
        std::string line;
        while (std::getline(in, line))
        {
            auto obj = detail::parse_jwt_object(line);
            if (!obj) continue;
            auto p = detail::find_str(obj->strings, "principal");
            if (!p) continue;
            auto& st = state_[std::string(*p)];
            if (auto l = detail::find_str(obj->strings, "label"))
            {
                st.labels.insert(std::string(*l));
            }
            if (auto s = detail::find_str(obj->strings, "secret"))
            {
                st.secret_tokens.insert(std::string(*s));
            }
        }
    }

    std::filesystem::path path_;
    mutable std::mutex mu_;
    StringMap<State> state_;
};

} // namespace sealdesk
