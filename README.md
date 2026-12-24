# yukari

The traversal implementation for Open Gensokyo Network, administratively supported by Starspun Works: direct end-to-end connectivity and hole punching.

Source: [opengensokyonet/yukari](https://github.com/opengensokyonet/yukari).

This repository contains the Yukari NAT traversal packages (`yukari_wire`, `yukari_address`, `yukari_connection`, `yukari_hole_punching`), and three packages for tests only: an in-memory NAT and firewall network simulator (`yukari_memory_network`), programs for testing on real UDP (`yukari_udp_network`) and what the integration tests share (`yukari_test_support`). The APIs are experimental and can change.

## Layout

Each package documents itself in its crate documentation; `cargo doc --workspace --no-deps --open` builds it.

| Package | What it is | `no_std` |
| --- | --- | --- |
| [`crates/yukari_wire`](crates/yukari_wire/src/lib.rs) | Wire formats (`v = 0`) for the Yukari NAT traversal extension: frames, `max_candidate_addresses` transport parameter, transport error codes, and `Part`. | no |
| [`crates/yukari_address`](crates/yukari_address/src/lib.rs) | `ExternalAddressSource`, three-layer read traits (local network changes, per-local external lookup, entity published candidates), shared address table, and source driver. | no |
| [`crates/yukari_connection`](crates/yukari_connection/src/lib.rs) | Multipath QUIC connection part and capabilities for negotiation, candidate addresses, pairing, probe quotas and path observation. | no |
| [`crates/yukari_hole_punching`](crates/yukari_hole_punching/src/lib.rs) | Default client address selection, retries, keepalives and consent checks, plus entity candidate publication and active probes. | no |
| [`crates/yukari_memory_network`](crates/yukari_memory_network/src/lib.rs) | A network in memory with NAT and firewall gateways, hosts, a forwarder and impairments, driven by a monotonic clock and a seed, for tests only. | no |
| [`crates/yukari_udp_network`](crates/yukari_udp_network/src/lib.rs) | Programs for testing on real UDP sockets: a forwarder between a client and an entity that registers with a token, for tests only. | no |
| [`crates/yukari_test_support`](crates/yukari_test_support/src/lib.rs) | The hosts of the endpoints in the integration tests and a client and a server with the Yukari part, compiled once for several test targets, for tests only. | no |

### Running hole punching

Add `yukari_connection::Part` to a multipath QUIC composition. Keep the connection and its handshake running while the host polls the [hole-punching futures](crates/yukari_hole_punching/src/external_driver.rs) through connection handles.

- On the client, use `drive_client_beside` to request new links alongside existing ones, or pass your own link provider to `drive_client_orchestrator`. To try new bindings, give `drive_client_with_locals` a callback that fills a list of local addresses in preference order and returns a future for the next list change. A fixed list can return `core::future::pending()`. Changing the list does not refill probe quota.
- On the entity, run `drive_entity_publisher` and `drive_entity_probes` concurrently. Give each a reader of the published addresses. The publisher also takes a local network change source and a withdrawal delay. It withholds punch candidates during prolonged quota shortages and restores them from the latest source when quota recovers. Use `drive_entity_probes_with` to obtain links through your own provider. The host owns the mapping from advertised addresses to local endpoints and must arrange for replies to reach the connection.

Custom policies use the same [connection capabilities](crates/yukari_connection/src/capabilities.rs). The connection checks each submitted pairing against current state and available quota. Each observer can retain its own path results.

## Development

Install [rustup](https://rustup.rs/). The repository pins `nightly-2026-12-22` with rustfmt and Clippy in `rust-toolchain.toml`. Run commands from the repository root so rustup selects this toolchain. The checks need Python 3.11 or later. Packages remain unpublished (`publish = false`). `nitori_crypto_aws_lc`, a development dependency, also needs a C compiler and CMake.

SNAFU is pinned to commit `03cb8d2e52a3b0b33a39cc3d4ce8a7075fa4ab58` in the public [Open Gensokyo Network fork](https://github.com/opengensokyonet/snafu), pending [upstream PR #565](https://github.com/shepmaster/snafu/pull/565). The kasen, nitori and sakuya packages are Git dependencies pinned to a commit. Cargo fetches them automatically; no sibling checkout is needed.

From the repository root:

```sh
scripts/check.sh
```

It checks that the Git dependencies are locked at the commits declared in `Cargo.toml`, formatting, Clippy with warnings denied, the tests of every package, the documentation tests and the documentation with warnings denied. A failing item does not stop the others; the script lists the failed items at the end. The environment variables Cargo reads itself, such as `CARGO_NET_OFFLINE`, `CARGO_BUILD_JOBS`, `RUST_TEST_THREADS` and `CARGO_TARGET_DIR`, apply to it as well.

The `yukari_memory_network` integration targets exercise QUIC through a forwarder (`quic`) and direct paths across NATs (`hole_punching`). From the repository root, run both with `cargo test --locked -p yukari_memory_network --test quic --test hole_punching`. Both build the sakuya endpoint.

The NAT lab checks real UDP sockets behind the NAT of the Linux kernel, between hosts in network namespaces of its own. It runs without root, leaves the network of the host alone and is not part of `scripts/check.sh`. It needs Python 3.11 or later, the commands `unshare`, `nsenter`, `ip` and `nft`, unprivileged user namespaces, and veth and nftables NAT in the kernel:

```sh
cargo build -p yukari_udp_network
crates/yukari_udp_network/nat_lab/run.sh
```

Where the system lacks something it needs, it says what and exits with status 77. `run.sh --help` lists the options, and [the checks](crates/yukari_udp_network/nat_lab/checks.py) state what they expect.

## Fuzzing

The separate [verification/yukari-fuzz](verification/yukari-fuzz) workspace exercises the public APIs of `yukari_wire` with cargo-fuzz and libFuzzer; it does not build `yukari_connection`, `yukari_hole_punching` or the sakuya endpoint. The `frames` target reads packet payloads with the frames of the extension, alone and mixed with those of QUIC version 1, and checks every frame, the octets taken and every failure against a separate decoding of the wire format; each frame writes back to the octets it was read from. The `transport_parameters` target reads transport parameters that include `max_candidate_addresses`, in any order, repeated or with wrong lengths, and checks the result against a separate decoding, writes it back and reads it again, and reads it as remembered for 0-RTT.

Cargo generates the verification workspace's lockfile locally. With cargo-fuzz installed, run from the repository root. Use a writable corpus directory first so the checked-in seeds remain available for repeat runs.

```sh
fuzz_dir=verification/yukari-fuzz
for target in frames transport_parameters; do
    mkdir -p "$fuzz_dir/corpus/$target"
    cargo fuzz run --fuzz-dir "$fuzz_dir" "$target" "$fuzz_dir/corpus/$target" "$fuzz_dir/seeds/$target" -- -max_total_time=60
done
```

To replay a saved input, pass its file path after the target, for example `cargo fuzz run --fuzz-dir verification/yukari-fuzz frames verification/yukari-fuzz/seeds/frames/all-frames`.

## License

Software and code examples are licensed under either [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY). Contributors retain copyright in their contributions. Project names and logos are not licensed as trademarks by these licenses.
