//! Reports observed addresses over QUIC for UDP hole punching tests.

#![recursion_limit = "1024"]

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
mod stop;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn main() -> std::process::ExitCode {
    yukari_udp_network::run_qad_provider(stop::requested())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn main() -> std::process::ExitCode {
    use std::io::Write;
    let _ = writeln!(
        std::io::stderr(),
        "UDP field trials require Linux, macOS or Windows"
    );
    std::process::ExitCode::FAILURE
}
