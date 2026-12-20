#pragma once

#include "gateway.hpp"

#include <sstream>
#include <string>
#include <string_view>

namespace sealdesk::mcp
{

// Minimal JSON-RPC 2.0 MCP endpoint routing tools/call through Gateway.
inline GatewayReply handle_rpc(
    const std::string& body,
    std::string_view auth_header,
    std::string_view user_token_header,
    std::string_view session_id,
    Gateway& gw)
{
    auto obj = detail::parse_jwt_object(body);
    if (!obj)
    {
        return {400, R"({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}})"};
    }

    std::string id_json = "null";
    if (auto id_str = detail::find_str(obj->strings, "id"))
    {
        id_json = detail::json_escape(*id_str);
    }
    else if (auto id_num = detail::find_num(obj->numbers, "id"))
    {
        id_json = std::to_string(static_cast<long long>(*id_num));
    }

    const auto method = detail::find_str(obj->strings, "method");
    if (!method)
    {
        return {400, "{\"jsonrpc\":\"2.0\",\"id\":" + id_json +
                         ",\"error\":{\"code\":-32600,\"message\":\"missing method\"}}"};
    }

    if (*method == "initialize")
    {
        return {
            200,
            "{\"jsonrpc\":\"2.0\",\"id\":" + id_json +
                ",\"result\":{\"protocolVersion\":\"2024-11-05\","
                "\"serverInfo\":{\"name\":\"sealdesk\",\"version\":\"0.1.0\"},"
                "\"capabilities\":{\"tools\":{}}}}"
        };
    }

    if (*method == "tools/list")
    {
        const auto p = gw.store().snapshot();
        std::ostringstream os;
        os << "{\"jsonrpc\":\"2.0\",\"id\":" << id_json << ",\"result\":{\"tools\":[";
        std::size_t idx = 0;
        for (const auto& [name, spec] : p->tools)
        {
            if (idx++ != 0) os << ',';
            os << "{\"name\":" << detail::json_escape(name)
               << ",\"description\":\"governed tool (" << to_string(spec.min_clearance) << ")\""
               << ",\"inputSchema\":{\"type\":\"object\"}}";
        }
        os << "]}}";
        return {200, os.str()};
    }

    if (*method == "tools/call")
    {
        const auto tool = detail::find_str(obj->strings, "tool");
        const auto args = detail::find_str(obj->strings, "args").value_or("");
        const auto target = detail::find_str(obj->strings, "target").value_or("");
        const auto approval_id = detail::find_str(obj->strings, "approval_id").value_or("");
        const auto amount = detail::find_num(obj->numbers, "amount");
        if (!tool)
        {
            return {400, "{\"jsonrpc\":\"2.0\",\"id\":" + id_json +
                             ",\"error\":{\"code\":-32602,\"message\":\"missing tool\"}}"};
        }
        const std::string sess = session_id.empty() ? "mcp" : std::string(session_id);
        GatewayReply res = gw.tool_call(
            auth_header, user_token_header, std::string(*tool),
            std::string(args), sess, std::string(approval_id),
            amount, std::string(target));
        if (res.status >= 200 && res.status < 300)
        {
            return {200, "{\"jsonrpc\":\"2.0\",\"id\":" + id_json + ",\"result\":" + res.body_json + "}"};
        }
        return {
            res.status,
            "{\"jsonrpc\":\"2.0\",\"id\":" + id_json +
                ",\"error\":{\"code\":-32001,\"message\":\"blocked by policy\",\"data\":" +
                res.body_json + "}}"
        };
    }

    return {
        404,
        "{\"jsonrpc\":\"2.0\",\"id\":" + id_json +
            ",\"error\":{\"code\":-32601,\"message\":\"method not found\"}}"
    };
}

} // namespace sealdesk::mcp
