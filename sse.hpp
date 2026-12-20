#pragma once

#include "gateway.hpp"

#include <algorithm>
#include <string>
#include <string_view>

namespace sealdesk::sse
{

struct ChunkVerdict
{
    bool blocked = false;
    std::string safe_text;
    std::string control_id;
    std::string detail;
};

// Scans streamed model deltas with a rolling overlap window so secrets, PII,
// or canary tokens split across chunk boundaries are still caught.
class RollingOutputInspector
{
public:
    explicit RollingOutputInspector(std::size_t overlap = 128)
        : overlap_(overlap)
    {
    }

    ChunkVerdict push(
        std::string_view delta,
        Gateway& gw,
        const Context& out_ctx,
        const Policy& p)
    {
        std::string window;
        window.reserve(tail_.size() + delta.size());
        window.append(tail_);
        window.append(delta);

        Decision dec = gw.inspect(window, out_ctx, p);
        if (dec.action == Action::Block)
        {
            const Finding* prim = dec.primary();
            return ChunkVerdict{
                true,
                "",
                prim ? prim->control_id : "output.blocked",
                prim ? prim->detail : "Blocked in streamed output"
            };
        }

        // Advance rolling tail while keeping enough context for split tokens.
        if (window.size() <= overlap_)
        {
            tail_ = std::move(window);
        }
        else
        {
            tail_ = window.substr(window.size() - overlap_);
        }

        std::string out_delta = std::string(delta);
        if (dec.action == Action::Redact)
        {
            // Return redacted portion corresponding to newly arrived bytes when possible.
            Decision single = gw.inspect(delta, out_ctx, p);
            out_delta = std::move(single.text);
        }
        return ChunkVerdict{false, std::move(out_delta), "", ""};
    }

    const std::string& tail() const noexcept
    {
        return tail_;
    }

private:
    std::size_t overlap_;
    std::string tail_;
};

inline std::string format_sse_data(std::string_view json_payload)
{
    return "data: " + std::string(json_payload) + "\n\n";
}

inline std::string format_sse_done()
{
    return "data: [DONE]\n\n";
}

} // namespace sealdesk::sse
