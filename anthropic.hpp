#pragma once

#include "gateway.hpp"

#include <string>
#include <string_view>

namespace sealdesk::anthropic
{

// Minimal adapter translating POST /v1/messages into Gateway::chat().
inline GatewayReply handle_messages(
    const std::string& body,
    std::string_view x_api_key,
    std::string_view auth_header,
    std::string_view user_token_header,
    std::string_view session_id,
    Gateway& gw)
{
    auto obj = detail::parse_jwt_object(body);
    if (!obj)
    {
        return {400, R"({"type":"error","error":{"type":"invalid_request_error","message":"invalid json"}})"};
    }

    std::string auth;
    if (!auth_header.empty())
    {
        auth = std::string(auth_header);
    }
    else if (!x_api_key.empty())
    {
        auth = "Bearer " + std::string(x_api_key);
    }

    const std::string model(detail::find_str(obj->strings, "model")
                                .value_or("mock/vulnerable-llm"));

    // Accept either flat "content" or the last "content" inside Anthropic messages[].
    std::string prompt;
    if (auto flat = detail::find_str(obj->strings, "content"))
    {
        prompt = std::string(*flat);
    }
    else if (auto extracted = upstream::extract_content(body))
    {
        prompt = std::move(*extracted);
    }

    GatewayReply reply = gw.chat(auth, user_token_header, model, prompt, session_id);
    if (reply.status < 200 || reply.status >= 300)
    {
        return {
            reply.status,
            "{\"type\":\"error\",\"error\":{\"type\":\"permission_error\",\"message\":" +
                detail::json_escape(reply.body_json) + "}}"
        };
    }

    std::string text = upstream::extract_content(reply.body_json).value_or("");
    return {
        200,
        "{\"id\":\"msg_sealdesk\",\"type\":\"message\",\"role\":\"assistant\",\"model\":" +
            detail::json_escape(model) +
            ",\"content\":[{\"type\":\"text\",\"text\":" + detail::json_escape(text) +
            "}],\"stop_reason\":\"end_turn\",\"usage\":{\"input_tokens\":0,\"output_tokens\":0}}"
    };
}

} // namespace sealdesk::anthropic
