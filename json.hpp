#pragma once

#include <cctype>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace sealdesk::json
{

struct Value;

using Array = std::vector<Value>;
using Object = std::map<std::string, Value, std::less<>>;

struct Value
{
    using Storage = std::variant<std::nullptr_t, bool, double, std::string, Array, Object>;
    Storage data = nullptr;

    bool is_null() const noexcept { return std::holds_alternative<std::nullptr_t>(data); }
    bool is_bool() const noexcept { return std::holds_alternative<bool>(data); }
    bool is_number() const noexcept { return std::holds_alternative<double>(data); }
    bool is_string() const noexcept { return std::holds_alternative<std::string>(data); }
    bool is_array() const noexcept { return std::holds_alternative<Array>(data); }
    bool is_object() const noexcept { return std::holds_alternative<Object>(data); }

    bool as_bool(bool def = false) const noexcept
    {
        return is_bool() ? std::get<bool>(data) : def;
    }

    double as_number(double def = 0.0) const noexcept
    {
        return is_number() ? std::get<double>(data) : def;
    }

    const std::string& as_string() const
    {
        return std::get<std::string>(data);
    }

    const Array& as_array() const
    {
        return std::get<Array>(data);
    }

    const Object& as_object() const
    {
        return std::get<Object>(data);
    }

    const Value* find(std::string_view key) const noexcept
    {
        if (!is_object())
        {
            return nullptr;
        }
        const auto& obj = std::get<Object>(data);
        auto it = obj.find(key);
        return (it == obj.end()) ? nullptr : &it->second;
    }

    std::optional<std::string_view> get_string(std::string_view key) const noexcept
    {
        if (const Value* v = find(key); v && v->is_string())
        {
            return std::get<std::string>(v->data);
        }
        return std::nullopt;
    }

    std::optional<double> get_number(std::string_view key) const noexcept
    {
        if (const Value* v = find(key); v && v->is_number())
        {
            return std::get<double>(v->data);
        }
        return std::nullopt;
    }

    std::optional<bool> get_bool(std::string_view key) const noexcept
    {
        if (const Value* v = find(key); v && v->is_bool())
        {
            return std::get<bool>(v->data);
        }
        return std::nullopt;
    }

    const Array* get_array(std::string_view key) const noexcept
    {
        if (const Value* v = find(key); v && v->is_array())
        {
            return &std::get<Array>(v->data);
        }
        return nullptr;
    }

    const Object* get_object(std::string_view key) const noexcept
    {
        if (const Value* v = find(key); v && v->is_object())
        {
            return &std::get<Object>(v->data);
        }
        return nullptr;
    }
};

namespace detail
{

inline void append_utf8(std::string& out, std::uint32_t cp)
{
    if (cp <= 0x7F)
    {
        out.push_back(static_cast<char>(cp));
    }
    else if (cp <= 0x7FF)
    {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
    else if (cp <= 0xFFFF)
    {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
    else if (cp <= 0x10FFFF)
    {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

class Parser
{
public:
    static constexpr int kMaxDepth = 32;

    explicit Parser(std::string_view src)
        : s_(src)
    {
    }

    std::optional<Value> parse()
    {
        skip_ws_();
        auto v = parse_value_(0);
        if (!v)
        {
            return std::nullopt;
        }
        skip_ws_();
        return (pos_ == s_.size()) ? v : std::nullopt;
    }

private:
    void skip_ws_()
    {
        while (pos_ < s_.size())
        {
            char c = s_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
            {
                ++pos_;
            }
            else
            {
                break;
            }
        }
    }

    bool parse_hex4_(std::uint32_t& out)
    {
        if (pos_ + 4 > s_.size())
        {
            return false;
        }
        out = 0;
        for (int i = 0; i < 4; ++i)
        {
            char c = s_[pos_++];
            out <<= 4;
            if (c >= '0' && c <= '9') out |= static_cast<std::uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') out |= static_cast<std::uint32_t>(10 + c - 'a');
            else if (c >= 'A' && c <= 'F') out |= static_cast<std::uint32_t>(10 + c - 'A');
            else return false;
        }
        return true;
    }

    std::optional<std::string> parse_string_()
    {
        if (pos_ >= s_.size() || s_[pos_] != '"')
        {
            return std::nullopt;
        }
        ++pos_;
        std::string out;
        while (pos_ < s_.size())
        {
            unsigned char c = static_cast<unsigned char>(s_[pos_++]);
            if (c == '"')
            {
                return out;
            }
            if (c < 0x20)
            {
                return std::nullopt;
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
                    case '/':  out.push_back('/');  break;
                    case 'b':  out.push_back('\b'); break;
                    case 'f':  out.push_back('\f'); break;
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    case 'u':
                    {
                        std::uint32_t cp = 0;
                        if (!parse_hex4_(cp))
                        {
                            return std::nullopt;
                        }
                        if (cp >= 0xD800 && cp <= 0xDBFF)
                        {
                            if (pos_ + 2 > s_.size() || s_[pos_] != '\\' || s_[pos_ + 1] != 'u')
                            {
                                return std::nullopt;
                            }
                            pos_ += 2;
                            std::uint32_t low = 0;
                            if (!parse_hex4_(low) || low < 0xDC00 || low > 0xDFFF)
                            {
                                return std::nullopt;
                            }
                            cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                        }
                        else if (cp >= 0xDC00 && cp <= 0xDFFF)
                        {
                            return std::nullopt;
                        }
                        append_utf8(out, cp);
                        break;
                    }
                    default:
                        return std::nullopt;
                }
            }
            else
            {
                out.push_back(static_cast<char>(c));
            }
        }
        return std::nullopt;
    }

    std::optional<Value> parse_number_()
    {
        std::size_t start = pos_;
        if (pos_ < s_.size() && s_[pos_] == '-') ++pos_;
        if (pos_ >= s_.size() || std::isdigit(static_cast<unsigned char>(s_[pos_])) == 0)
        {
            return std::nullopt;
        }
        while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_])) != 0) ++pos_;
        if (pos_ < s_.size() && s_[pos_] == '.')
        {
            ++pos_;
            if (pos_ >= s_.size() || std::isdigit(static_cast<unsigned char>(s_[pos_])) == 0)
            {
                return std::nullopt;
            }
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_])) != 0) ++pos_;
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E'))
        {
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            if (pos_ >= s_.size() || std::isdigit(static_cast<unsigned char>(s_[pos_])) == 0)
            {
                return std::nullopt;
            }
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_])) != 0) ++pos_;
        }
        try
        {
            double v = std::stod(std::string(s_.substr(start, pos_ - start)));
            if (!std::isfinite(v))
            {
                return std::nullopt;
            }
            return Value{v};
        }
        catch (...)
        {
            return std::nullopt;
        }
    }

    std::optional<Value> parse_array_(int depth)
    {
        if (depth >= kMaxDepth)
        {
            return std::nullopt;
        }
        ++pos_; // skip '['
        Array arr;
        skip_ws_();
        if (pos_ < s_.size() && s_[pos_] == ']')
        {
            ++pos_;
            return Value{std::move(arr)};
        }
        while (pos_ < s_.size())
        {
            skip_ws_();
            auto elem = parse_value_(depth + 1);
            if (!elem)
            {
                return std::nullopt;
            }
            arr.push_back(std::move(*elem));
            skip_ws_();
            if (pos_ < s_.size() && s_[pos_] == ',')
            {
                ++pos_;
                continue;
            }
            if (pos_ < s_.size() && s_[pos_] == ']')
            {
                ++pos_;
                return Value{std::move(arr)};
            }
            return std::nullopt;
        }
        return std::nullopt;
    }

    std::optional<Value> parse_object_(int depth)
    {
        if (depth >= kMaxDepth)
        {
            return std::nullopt;
        }
        ++pos_; // skip '{'
        Object obj;
        skip_ws_();
        if (pos_ < s_.size() && s_[pos_] == '}')
        {
            ++pos_;
            return Value{std::move(obj)};
        }
        while (pos_ < s_.size())
        {
            skip_ws_();
            auto key = parse_string_();
            if (!key)
            {
                return std::nullopt;
            }
            skip_ws_();
            if (pos_ >= s_.size() || s_[pos_] != ':')
            {
                return std::nullopt;
            }
            ++pos_;
            skip_ws_();
            auto val = parse_value_(depth + 1);
            if (!val)
            {
                return std::nullopt;
            }
            obj.insert_or_assign(std::move(*key), std::move(*val));
            skip_ws_();
            if (pos_ < s_.size() && s_[pos_] == ',')
            {
                ++pos_;
                continue;
            }
            if (pos_ < s_.size() && s_[pos_] == '}')
            {
                ++pos_;
                return Value{std::move(obj)};
            }
            return std::nullopt;
        }
        return std::nullopt;
    }

    std::optional<Value> parse_value_(int depth)
    {
        skip_ws_();
        if (pos_ >= s_.size())
        {
            return std::nullopt;
        }
        char c = s_[pos_];
        if (c == '"')
        {
            auto str = parse_string_();
            return str ? std::optional<Value>(Value{std::move(*str)}) : std::nullopt;
        }
        if (c == '{') return parse_object_(depth);
        if (c == '[') return parse_array_(depth);
        if (c == 't' && s_.substr(pos_, 4) == "true") { pos_ += 4; return Value{true}; }
        if (c == 'f' && s_.substr(pos_, 5) == "false") { pos_ += 5; return Value{false}; }
        if (c == 'n' && s_.substr(pos_, 4) == "null") { pos_ += 4; return Value{nullptr}; }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c)) != 0)
        {
            return parse_number_();
        }
        return std::nullopt;
    }

    std::string_view s_;
    std::size_t pos_ = 0;
};

} // namespace detail

inline std::optional<Value> parse(std::string_view src)
{
    return detail::Parser(src).parse();
}

} // namespace sealdesk::json
