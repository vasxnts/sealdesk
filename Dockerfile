FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake g++ libssl-dev make && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates libssl3 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /src/build/sealdesk /app/sealdesk
COPY --from=build /src/policy.json /app/policy.json
ENV SEALDESK_DATA_DIR=/app/data \
    SEALDESK_POLICY_FILE=/app/policy.json \
    SEALDESK_PORT=8081
EXPOSE 8081
CMD ["/app/sealdesk"]
