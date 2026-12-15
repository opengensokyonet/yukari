# yukari

The traversal implementation for Open Gensokyo Network, administratively supported by Starspun Works: direct end-to-end connectivity and hole punching.

Source: [opengensokyonet/yukari](https://github.com/opengensokyonet/yukari).

This repository currently contains two packages: `yukari_address`, the source of the external addresses of a link's local end, and `yukari_memory_network`, a network in memory with NAT and firewall gateways, for tests only. The current APIs are experimental and are not stable production APIs.

## Layout

- [`crates/yukari_address`](crates/yukari_address): the `ExternalAddressSource` trait, which reports the address an observation point sees a link's local end from and when it no longer holds, and the `ExternalAddressChange` it reports; depends on the `sakuya_link` package of [sakuya](https://github.com/opengensokyonet/sakuya).
- [`crates/yukari_memory_network`](crates/yukari_memory_network): address realms joined by NAT44 and firewall gateways (RFC 4787 mapping, port allocation, refresh, filtering and hairpinning), hosts with sockets, a forwarder node, impairments on connections and a record of every datagram's fate, all driven by a monotonic clock and a seed; a socket becomes a `sakuya_link` link binding with a link for each peer address, and an `ExternalAddressSource` reports the address a socket has toward an observer as the gateways on the way hold it. It depends on `sakuya_link`, `yukari_address`, the `nitori_clock` package of [nitori](https://github.com/opengensokyonet/nitori), `bytes`, `snafu` and `tokio`, and uses `nitori_clock_tokio` in its tests. Its end-to-end tests (`tests/quic`) run a `sakuya_endpoint_v1` server endpoint and client endpoint on the network, each behind a NAT, through the forwarder; they use the sakuya test packages, `kasen_handshake`, more `nitori` packages and `futures-core` as development dependencies. It is for tests only and is not meant for production.

## Development

Install [rustup](https://rustup.rs/). The repository pins `nightly-2026-11-25` with rustfmt and Clippy in `rust-toolchain.toml`. Run commands from the repository root so rustup selects this toolchain. Packages remain unpublished (`publish = false`).

SNAFU is pinned to commit `03cb8d2e52a3b0b33a39cc3d4ce8a7075fa4ab58` in the public [Open Gensokyo Network fork](https://github.com/opengensokyonet/snafu), pending [upstream PR #565](https://github.com/shepmaster/snafu/pull/565). The kasen, nitori and sakuya packages are Git dependencies pinned to a commit. Cargo fetches them automatically; no sibling checkout is needed.

From the repository root:

```sh
cargo fetch --locked
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace --all-targets
cargo test --locked --workspace --doc
```

The end-to-end tests of `yukari_memory_network` are a test target of their own, `cargo test --locked -p yukari_memory_network --test quic`; it compiles the sakuya endpoint, so it builds more slowly than the other tests.

## License

Software and code examples are licensed under either [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY). Contributors retain copyright in their contributions. Project names and logos are not licensed as trademarks by these licenses.
