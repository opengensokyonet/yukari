# yukari_connection

Yukari NAT traversal protocol and connection capabilities.

**Early preview `0.1.0-alpha.1`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
yukari_connection = "0.1.0-alpha.1"
```

## Adding traversal to a connection

Add `yukari_connection::Part` to a multipath QUIC connection to negotiate the extension and track candidate addresses. The connection checks pairing requests against the current candidates and probe quota.

Run the default drivers in `yukari_hole_punching` or use the `capabilities` module to implement your own policy.

[API documentation](https://docs.rs/yukari_connection/0.1.0-alpha.1) · [yukari repository](https://github.com/opengensokyonet/yukari)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
