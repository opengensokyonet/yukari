# yukari_address_discovery

External address observations from a QUIC address discovery connection.

**Early preview `0.1.0-alpha.1`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
yukari_address_discovery = "0.1.0-alpha.1"
```

## Learning an address from a provider

Create a `QadAddressSource` with `QadAddressSource::new(&connection)` on a separate QUIC address discovery (QAD) connection. Pass it to `yukari_address::driver::drive_external_address_source` and keep the provider connection alive.

Use the same local endpoints for discovery and traversal. A NAT may assign a different external address for a different destination.

[API documentation](https://docs.rs/yukari_address_discovery/0.1.0-alpha.1) · [yukari repository](https://github.com/opengensokyonet/yukari)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
