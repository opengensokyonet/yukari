# yukari_hole_punching

Client and entity hole punching over multipath QUIC.

**Early preview `0.1.0-alpha.1`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
yukari_hole_punching = "0.1.0-alpha.1"
```

## Driving both peers

Keep the multipath QUIC connection running with `yukari_connection::Part` on each peer. Use the drivers in `external_driver` alongside the connection.

- On the client, run `drive_client_beside` to try new links alongside existing ones.
- On the entity, run `drive_entity_publisher` and `drive_entity_probes` concurrently to advertise candidates and probe paths.

[API documentation](https://docs.rs/yukari_hole_punching/0.1.0-alpha.1) · [yukari repository](https://github.com/opengensokyonet/yukari)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
