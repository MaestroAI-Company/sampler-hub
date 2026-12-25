FROM ubuntu:24.04 AS runtime-base

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        libgomp1 \
        libstdc++6 \
        libvulkan1 \
        mesa-vulkan-drivers \
    && rm -f /usr/share/vulkan/icd.d/lvp_icd*.json \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 10001 sampler \
    && useradd --uid 10001 --gid 10001 --home-dir /data --shell /usr/sbin/nologin sampler \
    && mkdir -p /data \
    && chown sampler:sampler /data

VOLUME ["/data"]
ENV SAMPLER_HUB_NO_UPDATE_CHECK=1

USER sampler
WORKDIR /data

ENTRYPOINT ["/usr/local/bin/sampler-hub", "--data-dir", "/data"]
CMD ["run"]

FROM runtime-base AS prebuilt
ARG TARGETARCH
ARG BIN_DIR=binaries
COPY --chmod=0755 ${BIN_DIR}/${TARGETARCH}/sampler-hub /usr/local/bin/sampler-hub

FROM ubuntu:24.04 AS builder

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        curl \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

ENV CARGO_HOME=/root/.cargo
ENV RUSTUP_HOME=/root/.rustup
ENV PATH="/root/.cargo/bin:${PATH}"
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --profile minimal --default-toolchain stable

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p sampler-hub --no-default-features

FROM runtime-base AS local
COPY --from=builder --chmod=0755 /src/target/release/sampler-hub /usr/local/bin/sampler-hub
