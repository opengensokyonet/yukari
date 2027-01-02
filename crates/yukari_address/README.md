# yukari_address

External address tracking and shared candidate addresses for NAT traversal.

**Early preview `0.1.0-alpha.1`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
yukari_address = "0.1.0-alpha.1"
```

## Tracking external addresses

Register each `ExternalAddressSource` separately with the writer of a `SharedAddressTable`. Run `driver::drive_external_address_source` for each registration. If one source fails, the driver clears only that source’s observations.

Readers can look up the external address for a local endpoint or watch the deduplicated set of candidates to advertise.

[API documentation](https://docs.rs/yukari_address/0.1.0-alpha.1) · [yukari repository](https://github.com/opengensokyonet/yukari)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
