# yukari

The traversal implementation for Open Gensokyo Network, administratively supported by Starspun Works: direct end-to-end connectivity and hole punching.

Source: [opengensokyonet/yukari](https://github.com/opengensokyonet/yukari).

This repository currently contains two packages: the source of the external addresses of a link's local end, and a network in memory with NAT and firewall gateways, for tests only. The current APIs are experimental and are not stable production APIs.

## Layout

Each package documents itself in its crate documentation; `cargo doc --workspace --no-deps --open` builds it.

| Package | What it is | `no_std` |
| --- | --- | --- |
| [`crates/yukari_address`](crates/yukari_address/src/lib.rs) | The `ExternalAddressSource` trait, which reports the address an observation point sees a link's local end from, and the changes it reports. | no |
| [`crates/yukari_memory_network`](crates/yukari_memory_network/src/lib.rs) | A network in memory with NAT and firewall gateways, hosts, a forwarder and impairments, driven by a monotonic clock and a seed, for tests only. | no |

## Development

Install [rustup](https://rustup.rs/). The repository pins `nightly-2026-11-25` with rustfmt and Clippy in `rust-toolchain.toml`. Run commands from the repository root so rustup selects this toolchain. The checks need Python 3.11 or later. Packages remain unpublished (`publish = false`). `nitori_crypto_aws_lc`, a development dependency, also needs a C compiler and CMake.

SNAFU is pinned to commit `03cb8d2e52a3b0b33a39cc3d4ce8a7075fa4ab58` in the public [Open Gensokyo Network fork](https://github.com/opengensokyonet/snafu), pending [upstream PR #565](https://github.com/shepmaster/snafu/pull/565). The kasen, nitori and sakuya packages are Git dependencies pinned to a commit. Cargo fetches them automatically; no sibling checkout is needed.

From the repository root:

```sh
scripts/check.sh
```

It checks that the Git dependencies are locked at the commits declared in `Cargo.toml`, formatting, Clippy with warnings denied, the tests of every package, the documentation tests and the documentation with warnings denied. A failing item does not stop the others; the script lists the failed items at the end. The environment variables Cargo reads itself, such as `CARGO_NET_OFFLINE`, `CARGO_BUILD_JOBS`, `RUST_TEST_THREADS` and `CARGO_TARGET_DIR`, apply to it as well.

The end-to-end tests of `yukari_memory_network` are the test target `quic`, which is part of the workspace tests; `cargo test --locked -p yukari_memory_network --test quic` runs it alone. It compiles the sakuya endpoint, so it builds more slowly than the other tests.

## License

Software and code examples are licensed under either [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY). Contributors retain copyright in their contributions. Project names and logos are not licensed as trademarks by these licenses.
