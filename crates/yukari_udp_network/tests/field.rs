//! The public command lines, including a loopback traversal attempt.
//! The fixed address filter forbids direct probes to loopback.
#![cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use std::process::Command;
#[cfg(target_os = "linux")]
use std::{
    io::{BufRead, BufReader},
    process::{Child, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};

const PROVIDER: &str = env!("CARGO_BIN_EXE_yukari_qad_provider");
const CLIENT: &str = env!("CARGO_BIN_EXE_yukari_udp_client");
const ENTITY: &str = env!("CARGO_BIN_EXE_yukari_udp_entity");
#[cfg(target_os = "linux")]
const RELAY: &str = env!("CARGO_BIN_EXE_yukari_udp_forwarder");
const LOOPBACK: &str = "127.0.0.1:0";

#[test]
fn help_and_certificate_opt_in() {
    for program in [PROVIDER, CLIENT, ENTITY] {
        let output = Command::new(program).arg("--help").output().unwrap();
        assert!(output.status.success());
        assert!(
            String::from_utf8(output.stdout)
                .unwrap()
                .contains("--test-certificate")
        );
        let bad = Command::new(program).output().unwrap();
        assert_eq!(bad.status.code(), Some(2));
        assert!(
            String::from_utf8(bad.stderr)
                .unwrap()
                .contains("--test-certificate")
        );
    }
}

#[test]
fn address_and_duration_boundaries_fail_before_binding() {
    for (bind, provider, forwarder, seconds, message) in [
        (LOOPBACK, "224.0.0.1:5", "127.0.0.1:8", "1", "multicast"),
        (
            LOOPBACK,
            "127.0.0.1:5",
            "255.255.255.255:7",
            "1",
            "broadcast",
        ),
        ("[::1]:0", "[::1]:5", "[ff02::1]:7", "1", "multicast"),
        ("[fe80::1%2]:1", "[::1]:5", "[::1]:6", "1", "scope"),
        ("[fe80::1]:0", "[::1]:5", "[::1]:6", "1", "link-local"),
        (
            "[::1]:0",
            "[::ffff:255.255.255.255]:5",
            "[::1]:6",
            "1",
            "native IPv4",
        ),
        (LOOPBACK, LOOPBACK, "127.0.0.1:6", "1", "nonzero"),
        (LOOPBACK, "0.0.0.0:5", "127.0.0.1:6", "1", "unspecified"),
        (LOOPBACK, "[::1]:5", "127.0.0.1:6", "1", "family"),
        (LOOPBACK, "127.0.0.1:6", "127.0.0.1:6", "86400", "distinct"),
        (LOOPBACK, "127.0.0.1:5", "127.0.0.1:6", "0", "1..=86400"),
        (LOOPBACK, "127.0.0.1:5", "127.0.0.1:6", "86401", "1..=86400"),
        (LOOPBACK, "127.0.0.1:5", "127.0.0.1:6", "x", "seconds"),
    ] {
        let output = Command::new(CLIENT)
            .args([
                "--test-certificate",
                "--bind",
                bind,
                "--provider",
                provider,
                "--forwarder",
                forwarder,
                "--observe-seconds",
                seconds,
            ])
            .output()
            .unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(2), "{stderr}");
        assert!(stderr.contains(message), "{stderr}");
        assert!(output.stdout.is_empty());
    }
}

#[cfg(target_os = "linux")]
struct Process {
    child: Child,
    lines: Receiver<String>,
}
#[cfg(target_os = "linux")]
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
#[cfg(target_os = "linux")]
impl Process {
    fn exit(&mut self, deadline: Instant, code: i32) {
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert_eq!(status.code(), Some(code), "{status}");
                break;
            }
            assert!(Instant::now() < deadline, "process did not exit");
            thread::sleep(Duration::from_millis(10));
        }
        while let Ok(line) = self
            .lines
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            assert!(
                !line.starts_with("event=result "),
                "duplicate result: {line}"
            );
        }
    }

    fn terminate(&self) {
        assert!(
            Command::new("kill")
                .args(["-TERM", &self.child.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
    }

    fn start(program: &str, args: &[&str]) -> Self {
        let child = Command::new(program)
            .args(args)
            .env("YUKARI_FORWARDER_TOKEN", "loopback")
            .stdout(Stdio::piped())
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let (sender, lines) = mpsc::sync_channel(32);
        let mut process = Self { child, lines };
        let stdout = process.child.stdout.take().unwrap();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        process
    }
    fn expect(&self, prefix: &str, deadline: Instant) -> String {
        let mut last = String::new();
        loop {
            last = self
                .lines
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|err| panic!("waiting for {prefix}, last line {last:?}: {err}"));
            if let Some(value) = last.strip_prefix(prefix) {
                return value.to_string();
            }
        }
    }
}

#[test]
#[cfg(target_os = "linux")]
#[ignore = "needs real UDP and network interface monitoring"]
fn loopback_uses_qad_and_the_relay_without_probing_loopback() {
    let deadline = Instant::now() + Duration::from_secs(50);
    let relay = Process::start(RELAY, &[LOOPBACK]);
    let forwarder = relay.expect("listening on ", deadline);
    let mut provider = Process::start(PROVIDER, &["--test-certificate", "--listen", LOOPBACK]);
    let qad = provider.expect("event=bound local=", deadline);
    let args = [
        "--test-certificate",
        "--bind",
        LOOPBACK,
        "--forwarder",
        &forwarder,
        "--provider",
        &qad,
        "--observe-seconds",
        "6",
    ];
    let mut entity = Process::start(ENTITY, &args);
    let check = |process: &Process| {
        let local = process.expect("event=bound local=", deadline);
        let observation = process.expect("event=observed ", deadline);
        assert!(observation.starts_with(&format!("local={local} external={local} ")));
    };
    check(&entity);
    entity.expect("event=registration_sent ", deadline);
    let mut client = Process::start(CLIENT, &args);
    check(&client);
    for process in [&mut client, &mut entity] {
        let result = process.expect("event=result ", deadline);
        assert!(
            result.contains("status=ok")
                && result.contains("punch=timeout")
                && result.contains("relay=true fallback=false"),
            "{result}"
        );
        process.exit(deadline, 0);
    }
    for _ in 0..2 {
        assert_eq!(provider.expect("event=peer_close code=", deadline), "0");
    }
    let mut waiting = Process::start(ENTITY, &args);
    waiting.expect("event=registration_sent ", deadline);
    waiting.terminate();
    let line = waiting.expect("event=result ", deadline);
    assert!(
        line.contains("status=error stage=Admission reason=interrupted"),
        "{line}"
    );
    waiting.exit(deadline, 1);
    let mut active = Process::start(ENTITY, &args);
    active.expect("event=registration_sent ", deadline);
    provider.terminate();
    let line = active.expect("event=result ", deadline);
    assert!(
        line.contains("status=error stage=Admission reason=discovery_closed"),
        "{line}"
    );
    assert!(
        line.contains("external=unknown last_observed=127.0.0.1:"),
        "{line}"
    );
    active.exit(deadline, 1);
    provider.exit(deadline, 0);
}

#[test]
fn closed_stdout_during_help_is_a_controlled_failure() {
    for program in [CLIENT, ENTITY, PROVIDER] {
        let (read, write) = std::io::pipe().unwrap();
        drop(read);
        let result = Command::new(program)
            .arg("--help")
            .stdout(write)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1));
        let error = String::from_utf8(result.stderr).unwrap();
        assert!(
            error.contains("event=error") && !error.contains("panicked"),
            "{error}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs real UDP and network interface monitoring"]
fn closed_stdout_during_final_result_falls_back_to_stderr() {
    let (read, write) = std::io::pipe().unwrap();
    drop(read);
    let result = Command::new(CLIENT)
        .args([
            "--test-certificate",
            "--bind",
            LOOPBACK,
            "--provider",
            "127.0.0.1:4434",
            "--forwarder",
            "127.0.0.1:4433",
        ])
        .stdout(write)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    let error = String::from_utf8(result.stderr).unwrap();
    assert_eq!(error.matches("event=result ").count(), 1, "{error}");
    assert!(
        error.contains("event=error") && !error.contains("panicked"),
        "{error}"
    );
}
