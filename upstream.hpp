#pragma once

#include "audit.hpp"
#include "json.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>

namespace sealdesk::upstream
{

struct Config
{
    std::string url;
    std::string api_key;
    int timeout_s = 15;
    int max_failures = 3;
    double cooldown_s = 30.0;

    bool configured() const noexcept
    {
        return !url.empty() && !api_key.empty();
    }

    static Config from_env()
    {
        Config cfg;
        if (const char* u = std::getenv("SEALDESK_UPSTREAM_URL"))
        {
            cfg.url = u;
        }
        else
        {
            cfg.url = "https://openrouter.ai/api/v1/chat/completions";
        }
        if (const char* k = std::getenv("SEALDESK_UPSTREAM_KEY"))
        {
            cfg.api_key = k;
        }
        if (const char* t = std::getenv("SEALDESK_UPSTREAM_TIMEOUT"))
        {
            int v = std::atoi(t);
            if (v > 0 && v <= 120) cfg.timeout_s = v;
        }
        return cfg;
    }
};

struct ParsedUrl
{
    bool tls = true;
    std::string host;
    std::string port;
    std::string path;
};

inline std::optional<ParsedUrl> parse_url(std::string_view url)
{
    ParsedUrl out;
    if (url.starts_with("https://"))
    {
        out.tls = true;
        out.port = "443";
        url.remove_prefix(8);
    }
    else if (url.starts_with("http://"))
    {
        out.tls = false;
        out.port = "80";
        url.remove_prefix(7);
    }
    else
    {
        return std::nullopt;
    }

    auto slash = url.find('/');
    std::string_view authority = (slash == std::string_view::npos) ? url : url.substr(0, slash);
    out.path = (slash == std::string_view::npos) ? "/" : std::string(url.substr(slash));

    auto colon = authority.find(':');
    if (colon != std::string_view::npos)
    {
        out.host = std::string(authority.substr(0, colon));
        out.port = std::string(authority.substr(colon + 1));
    }
    else
    {
        out.host = std::string(authority);
    }
    if (out.host.empty() || out.port.empty())
    {
        return std::nullopt;
    }
    return out;
}

inline std::string decode_chunked(std::string_view body)
{
    std::string out;
    std::size_t pos = 0;
    while (pos < body.size())
    {
        auto crlf = body.find("\r\n", pos);
        if (crlf == std::string_view::npos)
        {
            break;
        }
        std::string_view sz_line = body.substr(pos, crlf - pos);
        if (auto semi = sz_line.find(';'); semi != std::string_view::npos)
        {
            sz_line = sz_line.substr(0, semi);
        }
        std::size_t chunk_len = 0;
        try
        {
            chunk_len = std::stoull(std::string(sz_line), nullptr, 16);
        }
        catch (...)
        {
            break;
        }
        if (chunk_len == 0)
        {
            break;
        }
        pos = crlf + 2;
        if (pos + chunk_len > body.size())
        {
            break;
        }
        out.append(body.data() + pos, chunk_len);
        pos += chunk_len + 2;
    }
    return out;
}

// Extract choices[0].message.content from an OpenAI-compatible JSON reply.
inline std::optional<std::string> extract_content(std::string_view json)
{
    auto msg_pos = json.find("\"message\"");
    if (msg_pos == std::string_view::npos)
    {
        msg_pos = 0;
    }
    auto cpos = json.find("\"content\"", msg_pos);
    if (cpos == std::string_view::npos)
    {
        return std::nullopt;
    }
    cpos = json.find(':', cpos + 9);
    if (cpos == std::string_view::npos)
    {
        return std::nullopt;
    }
    ++cpos;
    while (cpos < json.size() && std::isspace(static_cast<unsigned char>(json[cpos])) != 0)
    {
        ++cpos;
    }
    if (cpos >= json.size() || json[cpos] != '"')
    {
        return std::nullopt;
    }
    ++cpos;
    std::string out;
    while (cpos < json.size())
    {
        char c = json[cpos++];
        if (c == '"')
        {
            return out;
        }
        if (c == '\\' && cpos < json.size())
        {
            char esc = json[cpos++];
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
                default:   out.push_back(esc);  break;
            }
        }
        else
        {
            out.push_back(c);
        }
    }
    return std::nullopt;
}

struct Result
{
    bool ok = false;
    int status = 0;
    std::string body;
    std::string error;
};

class Client
{
public:
    explicit Client(Config cfg = Config::from_env())
        : cfg_(std::move(cfg))
    {
    }

    bool enabled() const noexcept
    {
        return cfg_.configured();
    }

    Result chat_completion(std::string_view model, std::string_view prompt)
    {
        if (!cfg_.configured())
        {
            return {false, 0, "", "upstream not configured"};
        }
        if (!allow_request_())
        {
            return {false, 503, "", "upstream circuit open"};
        }

        // Strip optional "openrouter/" prefix before forwarding.
        if (model.starts_with("openrouter/"))
        {
            model.remove_prefix(11);
        }

        const std::string payload =
            "{\"model\":" + detail::json_escape(model) +
            ",\"messages\":[{\"role\":\"user\",\"content\":" +
            detail::json_escape(prompt) + "}]}";

        Result res = post_json_(payload);
        if (res.ok && res.status >= 200 && res.status < 300)
        {
            record_success_();
        }
        else
        {
            record_failure_();
        }
        return res;
    }

    // Streams SSE data frames from an OpenAI-compatible endpoint and invokes
    // on_delta() for each text delta. Returning false aborts the stream early.
    Result chat_completion_stream(
        std::string_view model,
        std::string_view prompt,
        const std::function<bool(std::string_view)>& on_delta)
    {
        if (!cfg_.configured())
        {
            return {false, 0, "", "upstream not configured"};
        }
        if (!allow_request_())
        {
            return {false, 503, "", "upstream circuit open"};
        }

        if (model.starts_with("openrouter/"))
        {
            model.remove_prefix(11);
        }

        const std::string payload =
            "{\"model\":" + detail::json_escape(model) +
            ",\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":" +
            detail::json_escape(prompt) + "}]}";

        Result res = stream_post_json_(payload, on_delta);
        if (res.ok)
        {
            record_success_();
        }
        else
        {
            record_failure_();
        }
        return res;
    }

private:
    static double now_s_()
    {
        return std::chrono::duration<double>(
                   std::chrono::steady_clock::now().time_since_epoch())
                   .count();
    }

    bool allow_request_()
    {
        std::lock_guard lock(mu_);
        if (failures_ < cfg_.max_failures)
        {
            return true;
        }
        return now_s_() >= open_until_;
    }

    void record_success_()
    {
        std::lock_guard lock(mu_);
        failures_ = 0;
        open_until_ = 0.0;
    }

    void record_failure_()
    {
        std::lock_guard lock(mu_);
        ++failures_;
        if (failures_ >= cfg_.max_failures)
        {
            open_until_ = now_s_() + cfg_.cooldown_s;
        }
    }

    Result post_json_(const std::string& body)
    {
        auto parsed = parse_url(cfg_.url);
        if (!parsed)
        {
            return {false, 0, "", "invalid upstream url"};
        }

        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        if (::getaddrinfo(parsed->host.c_str(), parsed->port.c_str(), &hints, &res) != 0 || !res)
        {
            return {false, 0, "", "dns lookup failed"};
        }

        int fd = -1;
        for (addrinfo* rp = res; rp != nullptr; rp = rp->ai_next)
        {
            fd = ::socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
            if (fd < 0) continue;
            timeval tv{};
            tv.tv_sec = cfg_.timeout_s;
            ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            if (::connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) break;
            ::close(fd);
            fd = -1;
        }
        ::freeaddrinfo(res);
        if (fd < 0)
        {
            return {false, 0, "", "upstream connect failed"};
        }

        std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(nullptr, &SSL_CTX_free);
        std::unique_ptr<SSL, decltype(&SSL_free)> ssl(nullptr, &SSL_free);

        if (parsed->tls)
        {
            ctx.reset(SSL_CTX_new(TLS_client_method()));
            if (!ctx || SSL_CTX_set_default_verify_paths(ctx.get()) != 1)
            {
                ::close(fd);
                return {false, 0, "", "tls ctx init failed"};
            }
            SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);

            ssl.reset(SSL_new(ctx.get()));
            if (!ssl)
            {
                ::close(fd);
                return {false, 0, "", "tls init failed"};
            }
            SSL_set_fd(ssl.get(), fd);
            SSL_set_tlsext_host_name(ssl.get(), parsed->host.c_str());
            SSL_set1_host(ssl.get(), parsed->host.c_str());
            if (SSL_connect(ssl.get()) != 1)
            {
                ::close(fd);
                return {false, 0, "", "tls handshake failed"};
            }
        }

        std::ostringstream req;
        req << "POST " << parsed->path << " HTTP/1.1\r\n"
            << "Host: " << parsed->host << "\r\n"
            << "User-Agent: sealdesk/0.1\r\n"
            << "Authorization: Bearer " << cfg_.api_key << "\r\n"
            << "Content-Type: application/json\r\n"
            << "Content-Length: " << body.size() << "\r\n"
            << "Connection: close\r\n\r\n"
            << body;
        const std::string wire = req.str();

        std::size_t sent = 0;
        while (sent < wire.size())
        {
            int n = ssl ? SSL_write(ssl.get(), wire.data() + sent, static_cast<int>(wire.size() - sent))
                        : static_cast<int>(::send(fd, wire.data() + sent, wire.size() - sent, MSG_NOSIGNAL));
            if (n <= 0)
            {
                ::close(fd);
                return {false, 0, "", "upstream write failed"};
            }
            sent += static_cast<std::size_t>(n);
        }

        std::string raw;
        char buf[4096];
        while (true)
        {
            int n = ssl ? SSL_read(ssl.get(), buf, sizeof(buf))
                        : static_cast<int>(::recv(fd, buf, sizeof(buf), 0));
            if (n <= 0) break;
            raw.append(buf, static_cast<std::size_t>(n));
            if (raw.size() > 2 * 1024 * 1024) break;
        }
        ::close(fd);

        auto hdr_end = raw.find("\r\n\r\n");
        if (hdr_end == std::string::npos)
        {
            return {false, 0, "", "malformed upstream response"};
        }
        int status = 0;
        auto sp = raw.find(' ');
        if (sp != std::string::npos && sp < hdr_end)
        {
            status = std::atoi(raw.c_str() + sp + 1);
        }

        std::string hdrs = raw.substr(0, hdr_end);
        for (char& c : hdrs) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        std::string resp_body = raw.substr(hdr_end + 4);
        if (hdrs.find("transfer-encoding: chunked") != std::string::npos)
        {
            resp_body = decode_chunked(resp_body);
        }

        return {status >= 200 && status < 300, status, std::move(resp_body), ""};
    }

    Result stream_post_json_(
        const std::string& body,
        const std::function<bool(std::string_view)>& on_delta)
    {
        auto parsed = parse_url(cfg_.url);
        if (!parsed)
        {
            return {false, 0, "", "invalid upstream url"};
        }

        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        if (::getaddrinfo(parsed->host.c_str(), parsed->port.c_str(), &hints, &res) != 0 || !res)
        {
            return {false, 0, "", "dns lookup failed"};
        }

        int fd = -1;
        for (addrinfo* rp = res; rp != nullptr; rp = rp->ai_next)
        {
            fd = ::socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
            if (fd < 0) continue;
            timeval tv{};
            tv.tv_sec = cfg_.timeout_s;
            ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            if (::connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) break;
            ::close(fd);
            fd = -1;
        }
        ::freeaddrinfo(res);
        if (fd < 0)
        {
            return {false, 0, "", "upstream connect failed"};
        }

        std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(nullptr, &SSL_CTX_free);
        std::unique_ptr<SSL, decltype(&SSL_free)> ssl(nullptr, &SSL_free);
        if (parsed->tls)
        {
            ctx.reset(SSL_CTX_new(TLS_client_method()));
            if (!ctx || SSL_CTX_set_default_verify_paths(ctx.get()) != 1)
            {
                ::close(fd);
                return {false, 0, "", "tls ctx init failed"};
            }
            SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
            ssl.reset(SSL_new(ctx.get()));
            if (!ssl)
            {
                ::close(fd);
                return {false, 0, "", "tls init failed"};
            }
            SSL_set_fd(ssl.get(), fd);
            SSL_set_tlsext_host_name(ssl.get(), parsed->host.c_str());
            SSL_set1_host(ssl.get(), parsed->host.c_str());
            if (SSL_connect(ssl.get()) != 1)
            {
                ::close(fd);
                return {false, 0, "", "tls handshake failed"};
            }
        }

        std::ostringstream req;
        req << "POST " << parsed->path << " HTTP/1.1\r\n"
            << "Host: " << parsed->host << "\r\n"
            << "User-Agent: sealdesk/0.1\r\n"
            << "Authorization: Bearer " << cfg_.api_key << "\r\n"
            << "Accept: text/event-stream\r\n"
            << "Content-Type: application/json\r\n"
            << "Content-Length: " << body.size() << "\r\n"
            << "Connection: close\r\n\r\n"
            << body;
        const std::string wire = req.str();
        std::size_t sent = 0;
        while (sent < wire.size())
        {
            int n = ssl ? SSL_write(ssl.get(), wire.data() + sent, static_cast<int>(wire.size() - sent))
                        : static_cast<int>(::send(fd, wire.data() + sent, wire.size() - sent, MSG_NOSIGNAL));
            if (n <= 0)
            {
                ::close(fd);
                return {false, 0, "", "upstream write failed"};
            }
            sent += static_cast<std::size_t>(n);
        }

        std::string buf_acc;
        char chunk[4096];
        bool headers_done = false;
        int status = 0;

        auto process_line = [&](std::string_view line) -> bool
        {
            if (!line.empty() && line.back() == '\r')
            {
                line.remove_suffix(1);
            }
            if (!line.starts_with("data:"))
            {
                return true;
            }
            line.remove_prefix(5);
            while (!line.empty() && line.front() == ' ') line.remove_prefix(1);
            if (line == "[DONE]")
            {
                return false;
            }
            auto parsed_frame = json::parse(line);
            if (!parsed_frame) return true;
            const auto* choices = parsed_frame->get_array("choices");
            if (!choices || choices->empty()) return true;
            const auto* delta = (*choices)[0].find("delta");
            if (!delta) return true;
            if (auto content = delta->get_string("content"); content && !content->empty())
            {
                return on_delta(*content);
            }
            return true;
        };

        bool aborted = false;
        while (!aborted)
        {
            int n = ssl ? SSL_read(ssl.get(), chunk, sizeof(chunk))
                        : static_cast<int>(::recv(fd, chunk, sizeof(chunk), 0));
            if (n <= 0) break;
            buf_acc.append(chunk, static_cast<std::size_t>(n));

            if (!headers_done)
            {
                auto hdr_end = buf_acc.find("\r\n\r\n");
                if (hdr_end == std::string::npos) continue;
                auto sp = buf_acc.find(' ');
                if (sp != std::string::npos && sp < hdr_end)
                {
                    status = std::atoi(buf_acc.c_str() + sp + 1);
                }
                buf_acc.erase(0, hdr_end + 4);
                headers_done = true;
                if (status < 200 || status >= 300)
                {
                    ::close(fd);
                    return {false, status, buf_acc, "upstream stream error"};
                }
            }

            std::size_t nl = 0;
            while ((nl = buf_acc.find('\n')) != std::string::npos)
            {
                std::string line = buf_acc.substr(0, nl);
                buf_acc.erase(0, nl + 1);
                if (!process_line(line))
                {
                    aborted = true;
                    break;
                }
            }
        }
        ::close(fd);
        return {headers_done && status >= 200 && status < 300, status, "", ""};
    }

    Config cfg_;
    std::mutex mu_;
    int failures_ = 0;
    double open_until_ = 0.0;
};

} // namespace sealdesk::upstream
