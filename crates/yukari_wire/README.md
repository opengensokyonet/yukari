# yukari_wire

QUIC frames, transport parameters and error codes for Yukari NAT traversal.

**Early preview `0.1.0-alpha.1`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
yukari_wire = "0.1.0-alpha.1"
```

## Reading and writing Yukari frames

Add `yukari_wire::Part` to the frame set and transport parameter list in `sakuya_wire_v1`. It handles candidate advertisements and withdrawals, path pairing, and the `max_candidate_addresses` transport parameter.

Use `yukari_connection` to track which advertised addresses are still valid.

[API documentation](https://docs.rs/yukari_wire/0.1.0-alpha.1) · [yukari repository](https://github.com/opengensokyonet/yukari)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
