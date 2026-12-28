//! Only standalone executables own process signal handling. Tokio can keep
//! its handlers installed even after the listener is dropped.
#[cfg(unix)]
pub(super) async fn requested() -> std::io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        _ = interrupt.recv() => {},
        _ = terminate.recv() => {},
    }
    Ok(())
}

#[cfg(windows)]
pub(super) async fn requested() -> std::io::Result<()> {
    tokio::signal::ctrl_c().await
}
