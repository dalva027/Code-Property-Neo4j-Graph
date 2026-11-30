# The image the comparison tools that compile code run in (clippy, cargo-geiger, CodeQL's Rust
# extractor): the Rust image plus clippy and the system libraries common build scripts look for
# (pkg-config, OpenSSL, a Python interpreter for pyo3, cmake and clang for bundled C code).
# Build scripts of the analyzed crates run in it, always with `--network none` (eval/tools/cargo_tools.py).
#
#   docker build -t codegraph-eval-build eval/tools
FROM rust:1-slim-bookworm
RUN rustup component add clippy rust-src \
    && apt-get update \
    && apt-get install -y --no-install-recommends pkg-config libssl-dev python3 cmake clang libclang-dev \
       perl make g++ git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# CodeQL's Rust extractor pins its own toolchain (1.99.0 for CodeQL 2.27.6) and asks rustup to
# install it; installed here, the extraction runs offline.
RUN rustup toolchain install 1.99.0 --profile minimal --component rust-src
ENV RUSTUP_TOOLCHAIN=$RUST_VERSION
