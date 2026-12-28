# UDP field trials

See the [build and run instructions](../../README.md#field-tests-on-linux). Use the same observation duration on both peers. These tools use public test credentials and belong on controlled test networks.

## Reading a trial

- `external` is the current QAD mapping at the end of observation. It becomes `unknown` on withdrawal or provider failure. `last_observed` retains the last address that provider reported, even when it is no longer usable.
- On a withdrawal the client writes `address=unknown`. Its last sample of that slot can predate an intervening replacement. The entity can report the preceding advertisement from its publish table until it reuses the slot.
- `validated_path` and `punch_ms` describe the earliest observed validation. The elapsed time after pairing refers to that path alone. Retained validation, abandonment and retirement timestamps let the sampler order changes that arrived together.
- `lost_direct_ms` is the time the last validated direct path was lost when the sampler can establish that time. A new ACK on the held, validated forwarder link must fall strictly after that loss and before any direct recovery to establish `fallback=true`. A single sample can show both historical fallback and a restored direct path. Ties at the loss or recovery boundary and passive changes without a reliable timestamp leave the ordering `unknown`.

## Ending a trial

The first peer to complete its observation window sends the end-to-end QUIC application close code `0x51414401`. The other peer accepts it only during observation. The final record distinguishes local completion (`completion=window`) from accepting peer completion (`completion=peer`). With different window lengths, the shorter window can end observation for both peers. Interruption uses `0x51414402` and failure uses `0x51414403`. An unexpected close, including code zero on this connection, fails the trial. Close codes on the separate provider connection never signal trial completion.

The standalone provider, client and entity own process signal handling. On Unix they listen for SIGINT and SIGTERM. On Windows they listen for Ctrl-C. Tokio can retain process signal handlers after a listener is dropped. Library callers pass their own independent stop future to each `run_*` invocation. The library installs no handlers.

During shutdown the binding continues to run. Each connection gets up to two seconds to close. In `event=shutdown`, `completed` counts drivers that finished and `forced` counts drivers dropped at the deadline, grouped by connection role. A forced stop alone does not change the trial result. If stdout fails, the tools clean up and exit with 1. When the final record cannot be written to stdout, the trial attempts to write it to stderr.
