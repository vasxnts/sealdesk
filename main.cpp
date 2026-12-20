#include "anthropic.hpp"
#include "gateway.hpp"
#include "mcp.hpp"
#include "sse.hpp"
#include "ui.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/rand.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cctype>
#include <cerrno>
#include <csignal>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <mutex>
#include <optional>
#include <queue>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

namespace
{

volatile std::sig_atomic_t g_stop = 0;

void on_signal(int)
{
    g_stop = 1;
}

constexpr std::size_t kMaxHeaderBytes = 16 * 1024;
constexpr std::size_t kMaxBodyBytes = 1024 * 1024;
constexpr std::size_t kMaxQueueDepth = 256;

const char* status_text(int code)
{
    switch (code)
    {
        case 200: return "OK";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 409: return "Conflict";
        case 413: return "Payload Too Large";
        case 429: return "Too Many Requests";
        case 503: return "Service Unavailable";
        default:  return "Error";
    }
}

std::string header_val(const sealdesk::StringMap<std::string>& h, std::string_view key)
{
    auto it = h.find(key);
    return (it == h.end()) ? "" : it->second;
}

std::optional<bool> find_bool_field(std::string_view body, std::string_view key)
{
    const std::string pat = "\"" + std::string(key) + "\"";
    std::size_t pos = body.find(pat);
    if (pos == std::string_view::npos)
    {
        return std::nullopt;
    }
    pos += pat.size();
    while (pos < body.size() && std::isspace(static_cast<unsigned char>(body[pos])) != 0)
    {
        ++pos;
    }
    if (pos >= body.size() || body[pos] != ':')
    {
        return std::nullopt;
    }
    ++pos;
    while (pos < body.size() && std::isspace(static_cast<unsigned char>(body[pos])) != 0)
    {
        ++pos;
    }
    if (body.substr(pos, 4) == "true") return true;
    if (body.substr(pos, 5) == "false") return false;
    return std::nullopt;
}

bool send_all(int fd, std::string_view data)
{
    std::size_t off = 0;
    while (off < data.size())
    {
        ssize_t n = ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
        if (n < 0)
        {
            if (errno == EINTR) continue;
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    return true;
}

void send_http(int fd, int status, std::string_view body,
               std::string_view content_type = "application/json")
{
    std::ostringstream os;
    os << "HTTP/1.1 " << status << ' ' << status_text(status)
       << "\r\nContent-Type: " << content_type
       << "\r\nContent-Length: " << body.size()
       << "\r\nConnection: close\r\n\r\n"
       << body;
    send_all(fd, os.str());
}

struct HttpRequest
{
    std::string method;
    std::string path;
    sealdesk::StringMap<std::string> headers;
    std::string body;
};

int read_request(int fd, HttpRequest& req)
{
    timeval tv{};
    tv.tv_sec = 5;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    std::string raw;
    raw.reserve(2048);
    char buf[4096];
    std::size_t hdr_end = std::string::npos;

    while ((hdr_end = raw.find("\r\n\r\n")) == std::string::npos)
    {
        if (raw.size() >= kMaxHeaderBytes)
        {
            return 413;
        }
        ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0)
        {
            if (n < 0 && errno == EINTR) continue;
            return 400;
        }
        raw.append(buf, static_cast<std::size_t>(n));
    }

    std::istringstream hs(raw.substr(0, hdr_end));
    std::string proto;
    if (!(hs >> req.method >> req.path >> proto))
    {
        return 400;
    }

    std::string line;
    std::getline(hs, line);
    while (std::getline(hs, line))
    {
        if (!line.empty() && line.back() == '\r')
        {
            line.pop_back();
        }
        if (line.empty())
        {
            break;
        }
        auto col = line.find(':');
        if (col == std::string::npos)
        {
            continue;
        }
        std::string k = line.substr(0, col);
        for (char& c : k)
        {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        std::string v = line.substr(col + 1);
        while (!v.empty() && (v.front() == ' ' || v.front() == '\t'))
        {
            v.erase(v.begin());
        }
        req.headers[k] = std::move(v);
    }

    std::size_t content_length = 0;
    if (auto it = req.headers.find("content-length"); it != req.headers.end())
    {
        try
        {
            std::size_t parsed = 0;
            unsigned long long len = std::stoull(it->second, &parsed);
            if (parsed != it->second.size() || len > kMaxBodyBytes)
            {
                return (len > kMaxBodyBytes) ? 413 : 400;
            }
            content_length = static_cast<std::size_t>(len);
        }
        catch (...)
        {
            return 400;
        }
    }

    req.body = raw.substr(hdr_end + 4);
    while (req.body.size() < content_length)
    {
        ssize_t n = ::recv(fd, buf, std::min(sizeof(buf), content_length - req.body.size()), 0);
        if (n <= 0)
        {
            if (n < 0 && errno == EINTR) continue;
            return 400;
        }
        req.body.append(buf, static_cast<std::size_t>(n));
    }
    if (req.body.size() > content_length)
    {
        req.body.resize(content_length);
    }
    return 0;
}

std::string approvals_json(sealdesk::Gateway& gw)
{
    const auto list = gw.approvals().list();
    std::ostringstream os;
    os << "{\"approvals\":[";
    for (std::size_t i = 0; i < list.size(); ++i)
    {
        const auto& r = list[i];
        if (i != 0) os << ',';
        os << "{\"id\":" << sealdesk::detail::json_escape(r.id)
           << ",\"status\":" << sealdesk::detail::json_escape(sealdesk::to_string(r.status))
           << ",\"agent_id\":" << sealdesk::detail::json_escape(r.agent_id)
           << ",\"tool\":" << sealdesk::detail::json_escape(r.tool)
           << ",\"requested_by\":" << sealdesk::detail::json_escape(r.requested_by)
           << ",\"who\":" << sealdesk::detail::json_escape(r.who);
        if (r.amount.has_value())
        {
            os << ",\"amount\":" << *r.amount;
        }
        os << '}';
    }
    os << "]}";
    return os.str();
}

std::string audit_tail_json(sealdesk::Gateway& gw)
{
    const auto records = gw.audit().tail(30);
    std::ostringstream os;
    os << "{\"records\":[";
    for (std::size_t i = 0; i < records.size(); ++i)
    {
        if (i != 0) os << ',';
        os << sealdesk::detail::canonical_json(records[i], true);
    }
    os << "]}";
    return os.str();
}

std::string policy_summary_json(sealdesk::Gateway& gw)
{
    const auto p = gw.store().snapshot();
    std::ostringstream os;
    os << "{\"name\":" << sealdesk::detail::json_escape(p->name)
       << ",\"version\":" << p->version
       << ",\"hash\":" << sealdesk::detail::json_escape(p->hash)
       << ",\"mode\":" << sealdesk::detail::json_escape(p->mode == sealdesk::PolicyMode::Enforce ? "enforce" : "monitor")
       << ",\"agents\":" << p->agents.size()
       << ",\"tools\":" << p->tools.size()
       << ",\"models\":" << p->models.size()
       << ",\"kill_switch\":[";
    std::size_t idx = 0;
    for (const auto& id : p->kill_switch)
    {
        if (idx++ != 0) os << ',';
        os << sealdesk::detail::json_escape(id);
    }
    os << "]}";
    return os.str();
}

sealdesk::GatewayReply route_request(const HttpRequest& req, sealdesk::Gateway& gw)
{
    const std::string auth = header_val(req.headers, "authorization");
    const std::string user_tok = header_val(req.headers, "x-user-token");
    const std::string session = header_val(req.headers, "x-session");

    if (req.method == "GET" && req.path == "/health")
    {
        const auto v = gw.audit().verify();
        return {
            v.ok ? 200 : 503,
            std::string("{\"status\":\"") + (v.ok ? "ok" : "degraded") + "\"}"
        };
    }

    if (req.method == "GET" && req.path == "/api/audit/verify")
    {
        const auto v = gw.audit().verify();
        return {
            200,
            std::string("{\"ok\":") + (v.ok ? "true" : "false") +
                ",\"count\":" + std::to_string(v.count) +
                ",\"reason\":" + sealdesk::detail::json_escape(v.reason) + "}"
        };
    }

    if (req.method == "GET" && req.path == "/api/audit/tail")
    {
        return {200, audit_tail_json(gw)};
    }

    if (req.method == "GET" && req.path == "/api/policy")
    {
        return {200, policy_summary_json(gw)};
    }

    if (req.method == "GET" && req.path == "/api/approvals")
    {
        return {200, approvals_json(gw)};
    }

    if (req.method == "POST" && req.path == "/api/sso/token")
    {
        const auto obj = sealdesk::detail::parse_jwt_object(req.body);
        if (!obj)
        {
            return {400, R"({"error":"invalid json"})"};
        }
        const auto user_ref = sealdesk::detail::find_str(obj->strings, "user");
        if (!user_ref)
        {
            return {400, R"({"error":"missing user"})"};
        }
        try
        {
            std::string tok = gw.issue_demo_token(*user_ref);
            return {200, "{\"token\":" + sealdesk::detail::json_escape(tok) + "}"};
        }
        catch (...)
        {
            return {404, R"({"error":"unknown user"})"};
        }
    }

    if (req.method == "POST" && req.path == "/api/approvals/decide")
    {
        const auto obj = sealdesk::detail::parse_jwt_object(req.body);
        const auto approve = find_bool_field(req.body, "approve");
        if (!obj || !approve)
        {
            return {400, R"({"error":"id and approve (bool) required"})"};
        }
        const auto id = sealdesk::detail::find_str(obj->strings, "id");
        if (!id)
        {
            return {400, R"({"error":"missing id"})"};
        }
        return gw.decide_approval(std::string(*id), *approve, user_tok);
    }

    if (req.method == "POST" && req.path == "/api/kill-switch")
    {
        const auto obj = sealdesk::detail::parse_jwt_object(req.body);
        const auto stopped = find_bool_field(req.body, "stopped");
        if (!obj || !stopped)
        {
            return {400, R"({"error":"agent_id and stopped (bool) required"})"};
        }
        const auto agent_id = sealdesk::detail::find_str(obj->strings, "agent_id");
        if (!agent_id)
        {
            return {400, R"({"error":"missing agent_id"})"};
        }
        return gw.set_kill_switch(*agent_id, *stopped, user_tok);
    }

    if (req.method == "POST" && req.path == "/v1/messages")
    {
        return sealdesk::anthropic::handle_messages(
            req.body, header_val(req.headers, "x-api-key"), auth, user_tok, session, gw);
    }

    if (req.method == "POST" && req.path == "/v1/chat/completions")
    {
        const auto obj = sealdesk::detail::parse_jwt_object(req.body);
        if (!obj)
        {
            return {400, R"({"error":"invalid json"})"};
        }
        const std::string model(sealdesk::detail::find_str(obj->strings, "model")
                                    .value_or("mock/vulnerable-llm"));
        const std::string content(sealdesk::detail::find_str(obj->strings, "content").value_or(""));
        return gw.chat(auth, user_tok, model, content, session);
    }

    if (req.method == "POST" && req.path == "/api/policy/reload")
    {
        return gw.reload_policy(user_tok);
    }

    if (req.method == "POST" && req.path == "/mcp")
    {
        return sealdesk::mcp::handle_rpc(req.body, auth, user_tok, session, gw);
    }

    if (req.method == "POST" && req.path == "/v1/tools/call")
    {
        const auto obj = sealdesk::detail::parse_jwt_object(req.body);
        if (!obj)
        {
            return {400, R"({"error":"invalid json"})"};
        }
        const auto tool = sealdesk::detail::find_str(obj->strings, "tool");
        if (!tool)
        {
            return {400, R"({"error":"missing tool"})"};
        }
        const std::string args(sealdesk::detail::find_str(obj->strings, "args").value_or(""));
        const std::string approval_id(sealdesk::detail::find_str(obj->strings, "approval_id").value_or(""));
        const std::string target(sealdesk::detail::find_str(obj->strings, "target").value_or(""));
        const auto amount = sealdesk::detail::find_num(obj->numbers, "amount");
        const std::string sess = session.empty() ? "default" : session;
        return gw.tool_call(auth, user_tok, std::string(*tool), args, sess, approval_id, amount, target);
    }

    return {404, R"({"error":"not found"})"};
}

void handle_client(int fd, sealdesk::Gateway& gw)
{
    HttpRequest req;
    int err = read_request(fd, req);
    if (err != 0)
    {
        send_http(fd, err, R"({"error":"bad request"})");
        ::close(fd);
        return;
    }

    if (req.method == "GET" && (req.path == "/" || req.path == "/index.html"))
    {
        send_http(fd, 200, sealdesk::kDashboardHtml, "text/html; charset=utf-8");
        ::close(fd);
        return;
    }

    if (req.method == "POST" && req.path == "/v1/chat/completions")
    {
        if (auto obj = sealdesk::json::parse(req.body); obj && obj->get_bool("stream").value_or(false))
        {
            const std::string auth = header_val(req.headers, "authorization");
            const std::string user_tok = header_val(req.headers, "x-user-token");
            const std::string session = header_val(req.headers, "x-session");
            const std::string model(obj->get_string("model").value_or("mock/vulnerable-llm"));
            const std::string content(obj->get_string("content").value_or(""));

            bool headers_sent = false;
            auto res = gw.chat_stream(auth, user_tok, model, content, session,
                                      [&](std::string_view sse_event) -> bool
            {
                if (!headers_sent)
                {
                    constexpr std::string_view hdr =
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: text/event-stream\r\n"
                        "Cache-Control: no-cache\r\n"
                        "Connection: close\r\n\r\n";
                    if (!send_all(fd, hdr)) return false;
                    headers_sent = true;
                }
                return send_all(fd, sse_event);
            });
            if (!headers_sent && !res.body_json.empty())
            {
                send_http(fd, res.status, res.body_json);
            }
            ::close(fd);
            return;
        }
    }

    const auto res = route_request(req, gw);
    send_http(fd, res.status, res.body_json);
    ::close(fd);
}

class WorkerPool
{
public:
    WorkerPool(std::size_t n_threads, sealdesk::Gateway& gw)
        : gw_(gw)
    {
        workers_.reserve(n_threads);
        for (std::size_t i = 0; i < n_threads; ++i)
        {
            workers_.emplace_back([this] { run_(); });
        }
    }

    ~WorkerPool()
    {
        {
            std::lock_guard lock(mu_);
            stopping_ = true;
        }
        cv_.notify_all();
        for (auto& t : workers_)
        {
            if (t.joinable()) t.join();
        }
    }

    bool submit(int fd)
    {
        {
            std::lock_guard lock(mu_);
            if (stopping_ || queue_.size() >= kMaxQueueDepth)
            {
                return false;
            }
            queue_.push(fd);
        }
        cv_.notify_one();
        return true;
    }

private:
    void run_()
    {
        while (true)
        {
            int fd = -1;
            {
                std::unique_lock lock(mu_);
                cv_.wait(lock, [this] { return stopping_ || !queue_.empty(); });
                if (stopping_ && queue_.empty())
                {
                    return;
                }
                fd = queue_.front();
                queue_.pop();
            }
            handle_client(fd, gw_);
        }
    }

    sealdesk::Gateway& gw_;
    std::mutex mu_;
    std::condition_variable cv_;
    std::queue<int> queue_;
    bool stopping_ = false;
    std::vector<std::thread> workers_;
};

std::vector<std::uint8_t> load_hmac_key(const std::string& data_dir)
{
    if (const char* env = std::getenv("SEALDESK_HMAC_KEY"))
    {
        std::string_view sv(env);
        if (sv.size() < 16)
        {
            throw std::runtime_error("SEALDESK_HMAC_KEY must be at least 16 bytes");
        }
        return std::vector<std::uint8_t>(sv.begin(), sv.end());
    }

    std::filesystem::create_directories(data_dir);
    const std::filesystem::path key_path = std::filesystem::path(data_dir) / ".hmac_key";
    if (std::filesystem::exists(key_path))
    {
        std::ifstream in(key_path, std::ios::binary);
        std::vector<std::uint8_t> key((std::istreambuf_iterator<char>(in)),
                                      std::istreambuf_iterator<char>());
        if (key.size() >= 16)
        {
            return key;
        }
    }

    std::vector<std::uint8_t> key(32);
    if (RAND_bytes(key.data(), static_cast<int>(key.size())) != 1)
    {
        throw std::runtime_error("RAND_bytes failed");
    }
    int fd = ::open(key_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0)
    {
        ssize_t written = ::write(fd, key.data(), key.size());
        ::fsync(fd);
        ::close(fd);
        if (written == static_cast<ssize_t>(key.size()))
        {
            std::cerr << "SEALDESK_HMAC_KEY not set; saved generated key to " << key_path << '\n';
        }
        else
        {
            std::cerr << "SEALDESK_HMAC_KEY not set; failed writing " << key_path << ", using ephemeral key\n";
        }
    }
    else
    {
        std::cerr << "SEALDESK_HMAC_KEY not set; generated ephemeral 32-byte key\n";
    }
    return key;
}

int load_port()
{
    if (const char* env = std::getenv("SEALDESK_PORT"))
    {
        int p = std::atoi(env);
        if (p > 0 && p < 65536) return p;
    }
    return 8081;
}

std::size_t load_workers()
{
    if (const char* env = std::getenv("SEALDESK_WORKERS"))
    {
        int w = std::atoi(env);
        if (w > 0 && w <= 64) return static_cast<std::size_t>(w);
    }
    return 8;
}

} // namespace

int main()
{
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);
    std::signal(SIGPIPE, SIG_IGN);

    try
    {
        const char* data_env = std::getenv("SEALDESK_DATA_DIR");
        const std::string data_dir = data_env ? data_env : "data";
        const char* pol_env = std::getenv("SEALDESK_POLICY_FILE");
        const std::filesystem::path policy_file = pol_env ? std::filesystem::path(pol_env)
                                                          : (std::filesystem::exists("policy.json") ? std::filesystem::path("policy.json") : std::filesystem::path{});
        const int port = load_port();
        const std::size_t workers = load_workers();

        sealdesk::Gateway gw(data_dir, load_hmac_key(data_dir), policy_file);
        WorkerPool pool(workers, gw);

        int srv = ::socket(AF_INET, SOCK_STREAM, 0);
        if (srv < 0)
        {
            std::cerr << "socket() failed\n";
            return 1;
        }
        int opt = 1;
        ::setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(static_cast<std::uint16_t>(port));

        if (::bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            ::listen(srv, 64) != 0)
        {
            std::cerr << "failed to bind 127.0.0.1:" << port << '\n';
            ::close(srv);
            return 1;
        }

        std::cout << "sealdesk listening on http://127.0.0.1:" << port
                  << " (" << workers << " workers)\n";

        pollfd pfd{};
        pfd.fd = srv;
        pfd.events = POLLIN;

        while (!g_stop)
        {
            int ready = ::poll(&pfd, 1, 250);
            if (ready <= 0)
            {
                continue;
            }
            int client = ::accept(srv, nullptr, nullptr);
            if (client < 0)
            {
                continue;
            }
            if (!pool.submit(client))
            {
                send_http(client, 503, R"({"error":"server overloaded"})");
                ::close(client);
            }
        }

        ::close(srv);
    }
    catch (const std::exception& e)
    {
        std::cerr << "fatal: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
