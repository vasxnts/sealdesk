#pragma once

#include "models.hpp"

#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <mutex>
#include <optional>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace sealdesk
{

struct AuditRecord
{
    std::uint64_t seq = 0;
    double ts = 0.0;
    std::string request_id;
    std::string kind;
    std::string agent_id;
    std::string user_id;
    std::string session_id;
    Direction direction = Direction::Input;
    Action action = Action::Allow;
    std::string summary;
    std::string control_id;
    std::string owasp;
    std::string policy_hash;
    std::uint32_t policy_version = 0;
    std::string prev;
    std::string hash;
};

struct VerifyResult
{
    bool ok = false;
    std::uint64_t count = 0;
    std::optional<std::uint64_t> broken_at;
    std::string reason;
};

namespace detail
{

inline std::string json_escape(std::string_view s)
{
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (unsigned char c : s)
    {
        switch (c)
        {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20)
                {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                }
                else
                {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
    return out;
}

inline std::string hex_encode(std::span<const std::uint8_t> bytes)
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (std::uint8_t b : bytes)
    {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0f]);
    }
    return out;
}

inline std::optional<std::array<std::uint8_t, 32>> hex_decode_32(std::string_view hex)
{
    if (hex.size() != 64)
    {
        return std::nullopt;
    }

    auto nibble = [](char c) -> int
    {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };

    std::array<std::uint8_t, 32> out{};
    for (std::size_t i = 0; i < 32; ++i)
    {
        int hi = nibble(hex[2 * i]);
        int lo = nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0)
        {
            return std::nullopt;
        }
        out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return out;
}

inline std::string canonical_json(const AuditRecord& r, bool include_hash)
{
    std::ostringstream os;
    os << std::setprecision(17)
       << "{"
       << "\"action\":" << json_escape(to_string(r.action)) << ","
       << "\"agent_id\":" << json_escape(r.agent_id) << ","
       << "\"control_id\":" << json_escape(r.control_id) << ","
       << "\"direction\":" << json_escape(to_string(r.direction)) << ",";
    if (include_hash)
    {
        os << "\"hash\":" << json_escape(r.hash) << ",";
    }
    os << "\"kind\":" << json_escape(r.kind) << ","
       << "\"owasp\":" << json_escape(r.owasp) << ","
       << "\"policy_hash\":" << json_escape(r.policy_hash) << ","
       << "\"policy_version\":" << r.policy_version << ","
       << "\"prev\":" << json_escape(r.prev) << ","
       << "\"request_id\":" << json_escape(r.request_id) << ","
       << "\"seq\":" << r.seq << ","
       << "\"session_id\":" << json_escape(r.session_id) << ","
       << "\"summary\":" << json_escape(r.summary) << ","
       << "\"ts\":" << r.ts << ","
       << "\"user_id\":" << json_escape(r.user_id)
       << "}";
    return os.str();
}

inline void write_all_and_sync(int fd, std::string_view data)
{
    std::size_t off = 0;
    while (off < data.size())
    {
        ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        if (n < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            throw std::runtime_error("audit write failed");
        }
        off += static_cast<std::size_t>(n);
    }
    if (::fsync(fd) != 0)
    {
        throw std::runtime_error("audit fsync failed");
    }
}

inline std::optional<Action> parse_action(std::string_view s)
{
    if (s == "allow") return Action::Allow;
    if (s == "monitor") return Action::Monitor;
    if (s == "redact") return Action::Redact;
    if (s == "require_approval") return Action::RequireApproval;
    if (s == "block") return Action::Block;
    return std::nullopt;
}

inline std::optional<Direction> parse_direction(std::string_view s)
{
    if (s == "input") return Direction::Input;
    if (s == "output") return Direction::Output;
    if (s == "both") return Direction::Both;
    return std::nullopt;
}

class CanonicalReader
{
public:
    explicit CanonicalReader(std::string_view s) : s_(s)
    {
    }

    bool expect_char(char c)
    {
        if (pos_ >= s_.size() || s_[pos_] != c)
        {
            return false;
        }
        ++pos_;
        return true;
    }

    bool expect_key(std::string_view key)
    {
        if (!expect_char('"') || s_.substr(pos_, key.size()) != key)
        {
            return false;
        }
        pos_ += key.size();
        return expect_char('"') && expect_char(':');
    }

    std::optional<std::string> read_string()
    {
        if (!expect_char('"'))
        {
            return std::nullopt;
        }
        std::string out;
        while (pos_ < s_.size())
        {
            char c = s_[pos_++];
            if (c == '"')
            {
                return out;
            }
            if (c == '\\')
            {
                if (pos_ >= s_.size())
                {
                    return std::nullopt;
                }
                char esc = s_[pos_++];
                switch (esc)
                {
                    case '"':  out.push_back('"');  break;
                    case '\\': out.push_back('\\'); break;
                    case 'b':  out.push_back('\b'); break;
                    case 'f':  out.push_back('\f'); break;
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    case 'u':
                    {
                        if (pos_ + 4 > s_.size())
                        {
                            return std::nullopt;
                        }
                        unsigned int cp = 0;
                        for (int i = 0; i < 4; ++i)
                        {
                            char h = s_[pos_++];
                            cp <<= 4;
                            if (h >= '0' && h <= '9') cp |= static_cast<unsigned int>(h - '0');
                            else if (h >= 'a' && h <= 'f') cp |= static_cast<unsigned int>(10 + h - 'a');
                            else return std::nullopt;
                        }
                        if (cp >= 0x20)
                        {
                            return std::nullopt;
                        }
                        out.push_back(static_cast<char>(cp));
                        break;
                    }
                    default:
                        return std::nullopt;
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

    std::optional<std::string_view> read_number_token()
    {
        std::size_t start = pos_;
        while (pos_ < s_.size() && s_[pos_] != ',' && s_[pos_] != '}')
        {
            ++pos_;
        }
        if (pos_ == start)
        {
            return std::nullopt;
        }
        return s_.substr(start, pos_ - start);
    }

    bool at_end() const noexcept
    {
        return pos_ == s_.size();
    }

private:
    std::string_view s_;
    std::size_t pos_ = 0;
};

} // namespace detail

class AuditLog
{
public:
    AuditLog(std::filesystem::path dir, std::vector<std::uint8_t> key)
        : dir_(std::move(dir)),
          log_path_(dir_ / "audit.jsonl"),
          head_path_(dir_ / "audit.head"),
          key_(std::move(key))
    {
        if (key_.empty())
        {
            throw std::invalid_argument("non-empty HMAC key required");
        }
        std::filesystem::create_directories(dir_);

        if (!std::filesystem::exists(log_path_) && !std::filesystem::exists(head_path_))
        {
            int fd = ::open(log_path_.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
            if (fd < 0)
            {
                throw std::runtime_error("cannot create audit.jsonl");
            }
            ::fsync(fd);
            ::close(fd);
            write_head_(genesis_hash_(), 0);
        }

        std::vector<AuditRecord> loaded;
        VerifyResult v = verify_locked_(&loaded);
        if (!v.ok)
        {
            throw std::runtime_error("invalid audit chain: " + v.reason);
        }

        auto [h, c] = read_head_();
        head_hash_ = std::move(h);
        count_ = c;
        records_ = std::move(loaded);
    }

    AuditRecord append(AuditRecord rec)
    {
        std::lock_guard lock(mu_);
        if (failed_)
        {
            throw std::runtime_error("audit unavailable after prior integrity error");
        }

        rec.seq = count_ + 1;
        rec.ts = std::chrono::duration<double>(
                     std::chrono::system_clock::now().time_since_epoch())
                     .count();
        rec.prev = head_hash_;
        rec.hash = digest_(rec);

        const std::string line = detail::canonical_json(rec, true) + "\n";
        int fd = ::open(log_path_.c_str(), O_WRONLY | O_APPEND, 0600);
        if (fd < 0)
        {
            failed_ = true;
            throw std::runtime_error("failed to open audit.jsonl");
        }

        try
        {
            detail::write_all_and_sync(fd, line);
            ::close(fd);
            write_head_(rec.hash, rec.seq);
        }
        catch (...)
        {
            ::close(fd);
            failed_ = true;
            throw;
        }

        head_hash_ = rec.hash;
        count_ = rec.seq;
        keep_tail_(rec);
        return rec;
    }

    VerifyResult verify() const
    {
        std::lock_guard lock(mu_);
        return verify_locked_(nullptr);
    }

    std::vector<AuditRecord> tail(std::size_t n = 30) const
    {
        std::lock_guard lock(mu_);
        if (records_.size() <= n)
        {
            return records_;
        }
        return std::vector<AuditRecord>(
            records_.end() - static_cast<std::ptrdiff_t>(n),
            records_.end());
    }

private:
    static constexpr std::size_t kMaxCachedTail = 256;

    static std::string genesis_hash_()
    {
        return std::string(64, '0');
    }

    void keep_tail_(const AuditRecord& rec)
    {
        records_.push_back(rec);
        if (records_.size() > kMaxCachedTail)
        {
            records_.erase(records_.begin());
        }
    }

    VerifyResult verify_locked_(std::vector<AuditRecord>* out_tail) const
    {
        std::ifstream in(log_path_, std::ios::binary);
        if (!in)
        {
            return {false, 0, 1, "unreadable audit.jsonl"};
        }

        std::uint64_t n = 0;
        std::string prev = genesis_hash_();
        std::string line;
        while (std::getline(in, line))
        {
            if (in.eof() && !line.empty())
            {
                return {false, n, n + 1, "incomplete trailing audit line"};
            }
            if (line.empty())
            {
                continue;
            }

            auto parsed = parse_canonical_(line);
            if (!parsed)
            {
                return {false, n, n + 1, "malformed audit line"};
            }
            if (parsed->seq != n + 1)
            {
                return {false, n, n + 1, "sequence mismatch"};
            }
            if (parsed->prev != prev)
            {
                return {false, n, n + 1, "previous hash mismatch"};
            }

            auto expected = detail::hex_decode_32(digest_(*parsed));
            auto actual = detail::hex_decode_32(parsed->hash);
            if (!expected || !actual ||
                CRYPTO_memcmp(expected->data(), actual->data(), 32) != 0)
            {
                return {false, n, n + 1, "HMAC mismatch"};
            }
            if (line != detail::canonical_json(*parsed, true))
            {
                return {false, n, n + 1, "noncanonical audit line"};
            }

            prev = parsed->hash;
            ++n;
            if (out_tail != nullptr)
            {
                out_tail->push_back(std::move(*parsed));
                if (out_tail->size() > kMaxCachedTail)
                {
                    out_tail->erase(out_tail->begin());
                }
            }
        }

        try
        {
            auto [hh, hc] = read_head_();
            if (hc != n)
            {
                return {false, n, n + 1, "head count mismatch"};
            }
            if (hh != prev)
            {
                return {false, n, n + 1, "head hash mismatch"};
            }
        }
        catch (const std::exception& e)
        {
            return {false, n, n + 1, e.what()};
        }
        return {true, n, std::nullopt, "ok"};
    }

    std::string digest_(const AuditRecord& r) const
    {
        const std::string payload = r.prev + detail::canonical_json(r, false);
        std::array<std::uint8_t, 32> mac{};
        unsigned int mac_len = 0;
        if (!HMAC(EVP_sha256(),
                  key_.data(), static_cast<int>(key_.size()),
                  reinterpret_cast<const unsigned char*>(payload.data()), payload.size(),
                  mac.data(), &mac_len) || mac_len != 32)
        {
            throw std::runtime_error("HMAC-SHA256 failed");
        }
        return detail::hex_encode(mac);
    }

    void write_head_(std::string_view hash, std::uint64_t count) const
    {
        const std::filesystem::path tmp = dir_ / ".audit-head.tmp";
        int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0)
        {
            throw std::runtime_error("failed to create temp audit.head");
        }

        try
        {
            std::string body = "{\"count\":" + std::to_string(count) +
                               ",\"hash\":" + detail::json_escape(hash) + "}\n";
            detail::write_all_and_sync(fd, body);
            ::close(fd);
            std::filesystem::rename(tmp, head_path_);

            int dfd = ::open(dir_.c_str(), O_RDONLY);
            if (dfd >= 0)
            {
                ::fsync(dfd);
                ::close(dfd);
            }
        }
        catch (...)
        {
            ::close(fd);
            std::filesystem::remove(tmp);
            throw;
        }
    }

    std::pair<std::string, std::uint64_t> read_head_() const
    {
        std::ifstream in(head_path_);
        if (!in)
        {
            throw std::runtime_error("missing audit.head");
        }
        std::string line;
        std::getline(in, line);
        detail::CanonicalReader rd(line);
        if (!rd.expect_char('{') || !rd.expect_key("count"))
        {
            throw std::runtime_error("corrupt audit.head");
        }
        auto cnt_tok = rd.read_number_token();
        if (!cnt_tok || !rd.expect_char(',') || !rd.expect_key("hash"))
        {
            throw std::runtime_error("corrupt audit.head");
        }
        auto hash = rd.read_string();
        if (!hash || !rd.expect_char('}') || !rd.at_end())
        {
            throw std::runtime_error("corrupt audit.head");
        }
        return {std::move(*hash), std::stoull(std::string(*cnt_tok))};
    }

    static std::optional<AuditRecord> parse_canonical_(std::string_view line)
    {
        detail::CanonicalReader rd(line);
        AuditRecord r;

        if (!rd.expect_char('{') || !rd.expect_key("action")) return std::nullopt;
        auto act = rd.read_string();
        if (!act) return std::nullopt;
        auto parsed_act = detail::parse_action(*act);
        if (!parsed_act) return std::nullopt;
        r.action = *parsed_act;

        if (!rd.expect_char(',') || !rd.expect_key("agent_id")) return std::nullopt;
        auto agent = rd.read_string();
        if (!agent) return std::nullopt;
        r.agent_id = std::move(*agent);

        if (!rd.expect_char(',') || !rd.expect_key("control_id")) return std::nullopt;
        auto cid = rd.read_string();
        if (!cid) return std::nullopt;
        r.control_id = std::move(*cid);

        if (!rd.expect_char(',') || !rd.expect_key("direction")) return std::nullopt;
        auto dir = rd.read_string();
        if (!dir) return std::nullopt;
        auto parsed_dir = detail::parse_direction(*dir);
        if (!parsed_dir) return std::nullopt;
        r.direction = *parsed_dir;

        if (!rd.expect_char(',') || !rd.expect_key("hash")) return std::nullopt;
        auto hash = rd.read_string();
        if (!hash) return std::nullopt;
        r.hash = std::move(*hash);

        if (!rd.expect_char(',') || !rd.expect_key("kind")) return std::nullopt;
        auto kind = rd.read_string();
        if (!kind) return std::nullopt;
        r.kind = std::move(*kind);

        if (!rd.expect_char(',') || !rd.expect_key("owasp")) return std::nullopt;
        auto owasp = rd.read_string();
        if (!owasp) return std::nullopt;
        r.owasp = std::move(*owasp);

        if (!rd.expect_char(',') || !rd.expect_key("policy_hash")) return std::nullopt;
        auto phash = rd.read_string();
        if (!phash) return std::nullopt;
        r.policy_hash = std::move(*phash);

        if (!rd.expect_char(',') || !rd.expect_key("policy_version")) return std::nullopt;
        auto pver = rd.read_number_token();
        if (!pver) return std::nullopt;

        if (!rd.expect_char(',') || !rd.expect_key("prev")) return std::nullopt;
        auto prev = rd.read_string();
        if (!prev) return std::nullopt;
        r.prev = std::move(*prev);

        if (!rd.expect_char(',') || !rd.expect_key("request_id")) return std::nullopt;
        auto rid = rd.read_string();
        if (!rid) return std::nullopt;
        r.request_id = std::move(*rid);

        if (!rd.expect_char(',') || !rd.expect_key("seq")) return std::nullopt;
        auto seq = rd.read_number_token();
        if (!seq) return std::nullopt;

        if (!rd.expect_char(',') || !rd.expect_key("session_id")) return std::nullopt;
        auto sess = rd.read_string();
        if (!sess) return std::nullopt;
        r.session_id = std::move(*sess);

        if (!rd.expect_char(',') || !rd.expect_key("summary")) return std::nullopt;
        auto sum = rd.read_string();
        if (!sum) return std::nullopt;
        r.summary = std::move(*sum);

        if (!rd.expect_char(',') || !rd.expect_key("ts")) return std::nullopt;
        auto ts = rd.read_number_token();
        if (!ts) return std::nullopt;

        if (!rd.expect_char(',') || !rd.expect_key("user_id")) return std::nullopt;
        auto uid = rd.read_string();
        if (!uid) return std::nullopt;
        r.user_id = std::move(*uid);

        if (!rd.expect_char('}') || !rd.at_end())
        {
            return std::nullopt;
        }

        try
        {
            r.policy_version = static_cast<std::uint32_t>(std::stoul(std::string(*pver)));
            r.seq = std::stoull(std::string(*seq));
            r.ts = std::stod(std::string(*ts));
        }
        catch (...)
        {
            return std::nullopt;
        }
        return r;
    }

    std::filesystem::path dir_;
    std::filesystem::path log_path_;
    std::filesystem::path head_path_;
    std::vector<std::uint8_t> key_;
    mutable std::mutex mu_;
    bool failed_ = false;
    std::string head_hash_;
    std::uint64_t count_ = 0;
    std::vector<AuditRecord> records_;
};

} // namespace sealdesk
