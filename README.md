# yukari

The traversal implementation for Open Gensokyo Network, administratively supported by Starspun Works: direct end-to-end connectivity and hole punching.

Source: [opengensokyonet/yukari](https://github.com/opengensokyonet/yukari).

**Early preview `0.1.0-alpha.1`** · Use Rust `nightly-2026-12-22`. The APIs may change.

The crates.io release includes five NAT traversal libraries. Add the ones you need to your `Cargo.toml`.

```toml
[dependencies]
yukari_wire = "0.1.0-alpha.1"
yukari_address = "0.1.0-alpha.1"
yukari_address_discovery = "0.1.0-alpha.1"
yukari_connection = "0.1.0-alpha.1"
yukari_hole_punching = "0.1.0-alpha.1"
```

Three test packages stay unpublished. `yukari_memory_network` simulates NATs and firewalls, `yukari_udp_network` runs field tests over UDP, and `yukari_test_support` provides shared integration test fixtures.

## Layout

Each package documents itself in its crate documentation; `cargo doc --workspace --no-deps --open` builds it.

| Package | What it is | `no_std` |
| --- | --- | --- |
| [`crates/yukari_wire`](crates/yukari_wire/src/lib.rs) | Wire formats (`v = 0`) for the Yukari NAT traversal extension: frames, `max_candidate_addresses` transport parameter, transport error codes, and `Part`. | no |
| [`crates/yukari_address`](crates/yukari_address/src/lib.rs) | `ExternalAddressSource`, three-layer read traits (local network changes, per-local external lookup, entity published candidates), shared address table, and source driver. | no |
| [`crates/yukari_address_discovery`](crates/yukari_address_discovery/src/lib.rs) | A QUIC address discovery (QAD) watch as an external address source, with per-local changes and the provider connection’s close reason. | no |
| [`crates/yukari_connection`](crates/yukari_connection/src/lib.rs) | Multipath QUIC connection part and capabilities for negotiation, candidate addresses, pairing, probe quotas and path observation. | no |
| [`crates/yukari_hole_punching`](crates/yukari_hole_punching/src/lib.rs) | Default client address selection, retries, keepalives and consent checks, plus entity candidate publication and active probes. | no |
| [`crates/yukari_memory_network`](crates/yukari_memory_network/src/lib.rs) | A network in memory with NAT and firewall gateways, hosts, a forwarder and impairments, driven by a monotonic clock and a seed, for tests only. | no |
| [`crates/yukari_udp_network`](crates/yukari_udp_network/src/lib.rs) | UDP forwarder, QAD provider and client and entity programs for field tests. | no |
| [`crates/yukari_test_support`](crates/yukari_test_support/src/lib.rs) | The hosts of the endpoints in the integration tests and a client and a server with the Yukari part, compiled once for several test targets, for tests only. | no |

### Running hole punching

Add `yukari_connection::Part` to a multipath QUIC composition. Keep the connection and its handshake running while the host polls the [hole-punching futures](crates/yukari_hole_punching/src/external_driver.rs) through connection handles.

- On the client, use `drive_client_beside` to request new links alongside existing ones, or pass your own link provider to `drive_client_orchestrator`. To try new bindings, give `drive_client_with_locals` a callback that fills a list of local addresses in preference order and returns a future for the next list change. A fixed list can return `core::future::pending()`. Changing the list does not refill probe quota.
- On the entity, run `drive_entity_publisher` and `drive_entity_probes` concurrently. Give each a reader of the published addresses. The publisher also takes a local network change source and a withdrawal delay. It withholds punch candidates during prolonged quota shortages and restores them from the latest source when quota recovers. Use `drive_entity_probes_with` to obtain links through your own provider. The host owns the mapping from advertised addresses to local endpoints and must arrange for replies to reach the connection.

Custom policies use the same [connection capabilities](crates/yukari_connection/src/capabilities.rs). The connection checks each submitted pairing against current state and available quota. Each observer can retain its own path results.

### Discovering external addresses

Create a `yukari_address_discovery::QadAddressSource` with `new(&connection)` on a separate connection that receives QAD observations. Run `yukari_address::driver::drive_external_address_source` with a registration from the shared address table. Keep the provider connection alive alongside this driver. On close, the driver clears only that registration. The mapping applies to traffic to this provider and may differ for another destination.

### Field tests on Linux

Build with `cargo build -p yukari_udp_network --bins` at the repository root. The examples below use documentation addresses. Substitute the public host's IP and a specific local interface address on each peer. Allow UDP on the two server ports. Set `YUKARI_FORWARDER_TOKEN` to the same nonempty value in the forwarder and entity environments. It travels in cleartext. The required `--test-certificate` flag selects the shared example.com test credentials. Anyone with the keys can impersonate either server. Restrict access to the test participants and use no sensitive data.

Run the forwarder and provider in separate terminals on the public host. Use Ctrl-C or SIGTERM to stop them.

```sh
target/debug/yukari_udp_forwarder --listen 0.0.0.0:4433
target/debug/yukari_qad_provider --listen 0.0.0.0:4434 --test-certificate
```

Start the entity first. Wait for the forwarder to log its registration. Start the client on the other network within two minutes.

```sh
target/debug/yukari_udp_entity --test-certificate --bind 192.168.1.10:0 --provider 192.0.2.1:4434 --forwarder 192.0.2.1:4433
target/debug/yukari_udp_client --test-certificate --bind 192.168.2.10:0 --provider 192.0.2.1:4434 --forwarder 192.0.2.1:4433
```

Each side uses one UDP binding for both connections. The provider only supplies observations. Each peer requests them and sends a keep-alive every ten seconds. The end-to-end connection starts through the forwarder and runs the default traversal drivers without QAD.

Use distinct unicast destinations in the same address family as the local IP. The field tools reject IPv4 limited broadcast, IPv4-mapped IPv6, IPv6 link-local addresses and nonzero IPv6 scope IDs. Set `--observe-seconds N` on **both** peers to change the 90-second window after the end-to-end handshake (1 to 86400 seconds). Allow at least 30 seconds after a direct interruption for consent to expire, plus time for retries.

Collect stdout on both sides. Each trial writes one final `event=result` after cleanup. `status=error`, `stage` and `reason` identify failures. The chains of causes go to stderr. Setup waits are limited to 30 seconds each, except entity admission (120 seconds). An interrupted or failed trial exits with 1. Argument errors exit with 2 before a trial starts. The first peer to finish its window ends the trial for both peers. A normal end during observation gives `completion=window` or `completion=peer` and exits with 0, even without a direct path. An early interruption or unexpected close is an error. See the [field tool output and shutdown contract](crates/yukari_udp_network/README.md).

- `event=observed` and `event=lost` track QAD. `external` is the current mapping and becomes `unknown` on provider failure. `last_observed` retains the most recent report. The entity logs `event=publication_intent` for addresses proposed to the publisher. Negotiation or probe quota can prevent publication. `event=candidate` gives the slot, generation, address and withdrawal status. `evidence=Table` records a publish-table entry. `Written` means the QUIC frame source wrote that generation into a packet. Actual UDP transmission is unknown. `Received` means the client's candidate table applied the generation. Compare the two logs by slot and generation to check delivery. A withdrawal retains its preceding advertisement on the entity until slot reuse (`event=withdrawn_candidate`). Sampling can miss intermediate generations. The withdrawal frame carries no address. The client reports `address=unknown` because the last sampled advertisement may already have been replaced.
- `event=pairing` reports client submission or entity receipt of PAIR_PATH. `event=validated` records path validation independently, including passive validation before pairing. Times are in milliseconds since trial start. The final record includes first submission and receipt IDs where observed, the first validated path and time, delays from handshake completion and the delay from the observed pairing **of that path**. Missing or reversed observations give `unknown`. Each path event uses the multipath protocol's path ID. The peers sample on changes and every 50 ms, tracking up to 64 concurrent or retained paths and failing on overflow. `punch` distinguishes validation at the last sample, loss, explicit failure and timeout. See `event=path_failed` and `event=retired` for individual attempts.
- Each peer requests a PING on path 0 once per second. `relay_held` and `relay_validated` describe path state. `relay_ack_ms` records new acknowledgment progress on the active link to the forwarder after the handshake. `relay=true` requires a held, validated path with such progress within three seconds of the last sample. Otherwise it is `unknown`. `fallback=true` requires a new acknowledgment after loss of the last validated direct path while no direct path is available. This observation survives a later successful punch. Loss without that evidence gives `unknown`. These fields measure transport progress. They cannot establish which path carried application data or returned the ACK.

On completion, Ctrl-C or Unix SIGTERM, the trial requests application close on both connections and drives them with the binding for up to two seconds. The provider stops accepting and drains its connections on shutdown. The field tools require Linux, macOS or Windows. The ordinary UDP forwarder is independent of the field transport.

The in-memory test runs both peers behind independent NATs. To also run the real loopback command-line test on a host with UDP and interface monitoring, use `cargo test -p yukari_udp_network --test field -- --ignored`. Loopback is excluded by the probe address filter, so this checks discovery and continued relay connectivity.

## Development

Install [rustup](https://rustup.rs/). The repository pins `nightly-2026-12-22` with rustfmt and Clippy in `rust-toolchain.toml`. Run commands from the repository root so rustup selects this toolchain. The checks need Python 3.11 or later. `nitori_crypto_aws_lc` also needs a C compiler and CMake.

Cargo fetches the kasen, nitori and sakuya libraries from crates.io, including `nitori_snafu` under the name `snafu`. Only three test dependencies come from a pinned [sakuya](https://github.com/opengensokyonet/sakuya) Git revision. Cargo fetches `sakuya_test_support`, `sakuya_v1_test_client` and `sakuya_v1_test_server` automatically.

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
