//! Test-only command lines. No implicit choice of certificate.
use std::{
    env,
    io::{self, Write},
    net::SocketAddr,
    process::ExitCode,
    time::Duration,
};

use crate::{
    field::{self, Side, Trial},
    registration::RegistrationToken,
};
use nitori_clock_tokio::TokioClock;
use sakuya_udp_tokio::{IpVersions, UdpBindingConfig, UdpBindingRequest, UdpLinkDriver};
use snafu::{OptionExt, Report, ResultExt, Snafu};
use std::{cell::RefCell, ffi::OsString};

/// Run the QAD provider with the process arguments.
/// The caller supplies a stop request polled inside the runtime. This
/// function does not install process signal handlers.
pub fn run_qad_provider(stop: impl Future<Output = io::Result<()>>) -> ExitCode {
    run(Role::Provider, stop)
}
/// Run the connecting side of a field trial with the process arguments.
/// The caller supplies a stop request polled inside the runtime. This
/// function does not install process signal handlers.
pub fn run_client(stop: impl Future<Output = io::Result<()>>) -> ExitCode {
    run(Role::Client, stop)
}
/// Run the accepting side of a field trial with the process arguments.
/// The caller supplies a stop request polled inside the runtime. This
/// function does not install process signal handlers.
pub fn run_entity(stop: impl Future<Output = io::Result<()>>) -> ExitCode {
    run(Role::Entity, stop)
}

#[derive(Clone, Copy)]
enum Role {
    Provider,
    Client,
    Entity,
}
impl Role {
    fn usage(self) -> &'static str {
        match self {
            Self::Provider => "yukari_qad_provider --test-certificate --listen IP:PORT",
            Self::Client => {
                "yukari_udp_client --test-certificate --bind IP:PORT --provider IP:PORT --forwarder IP:PORT [--observe-seconds N]"
            }
            Self::Entity => {
                "yukari_udp_entity --test-certificate --bind IP:PORT --provider IP:PORT --forwarder IP:PORT [--observe-seconds N]"
            }
        }
    }
    fn help(self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "Usage: {}\n\nTests only. --test-certificate uses the public example.com test identity and test roots.\nAnyone with the test keys can impersonate a peer. Use only in a controlled test.\nUse bracketed IPv6 addresses. Port 0 selects a local port.\n-h, --help prints this help. Stop the standalone program with Ctrl-C or, on Unix, SIGTERM.",
            self.usage()
        )?;
        match self {
            Self::Provider => writeln!(
                out,
                "--listen binds a UDP address, for example 0.0.0.0:4434.\nProvides QUIC address observations only (address_discovery=0)."
            )?,
            side => {
                writeln!(
                    out,
                    "--bind selects a specific local IP and port for both connections.\n--provider is the QAD server. --forwarder is the UDP forwarder.\nUse distinct destinations. Use unicast addresses without IPv6 scope or link-local IPv6.\n--observe-seconds sets the observation time after the relay handshake (1..=86400, default 90).\nOutput uses event= records with elapsed times in milliseconds."
                )?;
                if matches!(side, Self::Entity) {
                    writeln!(
                        out,
                        "Set YUKARI_FORWARDER_TOKEN to the forwarder's token. It travels in cleartext.\nStart before the client. Admission times out after 120 seconds."
                    )?;
                }
            }
        }
        out.flush()
    }
}

struct Options {
    local: SocketAddr,
    trial: Option<Trial>,
}
#[derive(Debug, Snafu)]
enum ArgumentError {
    #[snafu(display("unexpected option {option:?}"))]
    Unexpected { option: OsString },
    #[snafu(display("repeated option {option:?}"))]
    Repeated { option: OsString },
    #[snafu(display("missing value for {option:?}"))]
    MissingValue { option: OsString },
    #[snafu(display("expected Unicode for {option:?}"))]
    Unicode { option: OsString },
    #[snafu(display("expected IP:PORT for {option:?}"))]
    Address {
        option: OsString,
        source: std::net::AddrParseError,
    },
    #[snafu(display("expected seconds for --observe-seconds"))]
    Seconds { source: std::num::ParseIntError },
    #[snafu(display("--observe-seconds must be 1..=86400"))]
    DurationRange,
    #[snafu(display("select --test-certificate explicitly"))]
    Certificate,
    #[snafu(display("missing local address"))]
    Local,
    #[snafu(display("IPv6 scope IDs are unsupported for {address}"))]
    Scope { address: SocketAddr },
    #[snafu(display("link-local IPv6 requires an interface for {address}"))]
    LinkLocal { address: SocketAddr },
    #[snafu(display("use a native IPv4 address for {address}"))]
    Mapped { address: SocketAddr },
    #[snafu(display("--bind requires a specific local IP"))]
    UnspecifiedLocal,
    #[snafu(display("missing --provider"))]
    Provider,
    #[snafu(display("missing --forwarder"))]
    Forwarder,
    #[snafu(display("use distinct --provider and --forwarder destinations"))]
    SameDestination,
    #[snafu(display("remote port must be nonzero for {address}"))]
    ZeroPort { address: SocketAddr },
    #[snafu(display("unspecified destination {address}"))]
    UnspecifiedRemote { address: SocketAddr },
    #[snafu(display("address family must match --bind for {address}"))]
    Family { address: SocketAddr },
    #[snafu(display("multicast address {address} is unsupported"))]
    Multicast { address: SocketAddr },
    #[snafu(display("broadcast address {address} is unsupported"))]
    Broadcast { address: SocketAddr },
    #[snafu(display("set YUKARI_FORWARDER_TOKEN"))]
    MissingToken,
    #[snafu(display("invalid YUKARI_FORWARDER_TOKEN"))]
    Token {
        source: crate::registration::RegistrationTokenError,
    },
}

fn validate(address: SocketAddr) -> Result<(), ArgumentError> {
    if address.ip().is_multicast() {
        return MulticastSnafu { address }.fail();
    }
    match address {
        SocketAddr::V4(v4) if v4.ip().is_broadcast() => BroadcastSnafu { address }.fail(),
        SocketAddr::V6(v6) if v6.scope_id() != 0 => ScopeSnafu { address }.fail(),
        SocketAddr::V6(v6) if v6.ip().is_unicast_link_local() => LinkLocalSnafu { address }.fail(),
        SocketAddr::V6(v6) if v6.ip().to_ipv4_mapped().is_some() => MappedSnafu { address }.fail(),
        _ => Ok(()),
    }
}

fn parse(role: Role) -> Result<Option<Options>, ArgumentError> {
    let mut args = env::args_os().skip(1);
    let mut local = None;
    let mut provider = None;
    let mut forwarder = None;
    let mut seconds = None;
    let mut test = false;
    let serving = matches!(role, Role::Provider);
    while let Some(option) = args.next() {
        let mut value = || {
            args.next()
                .with_context(|| MissingValueSnafu {
                    option: option.clone(),
                })?
                .into_string()
                .map_err(|_| ArgumentError::Unicode {
                    option: option.clone(),
                })
        };
        let dest = match option.to_str() {
            Some("--help" | "-h") => return Ok(None),
            Some("--test-certificate") if !test => {
                test = true;
                continue;
            }
            Some("--test-certificate") => return RepeatedSnafu { option }.fail(),
            Some("--observe-seconds") if !serving => {
                if seconds.is_some() {
                    return RepeatedSnafu { option }.fail();
                }
                let n = value()?.parse::<u64>().context(SecondsSnafu)?;
                if !(1..=86400).contains(&n) {
                    return DurationRangeSnafu.fail();
                }
                seconds = Some(n);
                continue;
            }
            Some("--listen") if serving => &mut local,
            Some("--bind") if !serving => &mut local,
            Some("--provider") if !serving => &mut provider,
            Some("--forwarder") if !serving => &mut forwarder,
            _ => return UnexpectedSnafu { option }.fail(),
        };
        if dest.is_some() {
            return RepeatedSnafu { option }.fail();
        }
        let address = value()?
            .parse::<SocketAddr>()
            .context(AddressSnafu { option })?;
        validate(address)?;
        *dest = Some(address);
    }
    if !test {
        return CertificateSnafu.fail();
    }
    let local = local.context(LocalSnafu)?;
    if serving {
        return Ok(Some(Options { local, trial: None }));
    }
    if local.ip().is_unspecified() {
        return UnspecifiedLocalSnafu.fail();
    }
    let provider = provider.context(ProviderSnafu)?;
    let forwarder = forwarder.context(ForwarderSnafu)?;
    if provider == forwarder {
        return SameDestinationSnafu.fail();
    }
    for address in [provider, forwarder] {
        if address.port() == 0 {
            return ZeroPortSnafu { address }.fail();
        }
        if address.ip().is_unspecified() {
            return UnspecifiedRemoteSnafu { address }.fail();
        }
        if address.is_ipv4() != local.is_ipv4() {
            return FamilySnafu { address }.fail();
        }
    }
    let side = if matches!(role, Role::Entity) {
        let secret = env::var_os("YUKARI_FORWARDER_TOKEN").context(MissingTokenSnafu)?;
        Side::Entity {
            registration: RegistrationToken::new(secret.into_encoded_bytes())
                .context(TokenSnafu)?
                .registration_datagram(),
        }
    } else {
        Side::Client
    };
    Ok(Some(Options {
        local,
        trial: Some(Trial {
            provider,
            forwarder,
            side,
            duration: Duration::from_secs(seconds.unwrap_or(90)),
        }),
    }))
}

#[derive(Debug, Snafu)]
enum RunError {
    #[snafu(display("starting runtime"))]
    Runtime { source: io::Error },
    #[snafu(display("reading network interfaces"))]
    Interfaces {
        source: sakuya_udp_tokio::ReadInterfacesError,
    },
    #[snafu(display("binding {local}"))]
    Bind {
        local: SocketAddr,
        source: sakuya_udp_tokio::BindError,
    },
    #[snafu(display("writing standard output"))]
    Output { source: io::Error },
    #[snafu(display("running UDP application"))]
    Application { source: field::TrialError },
}

impl RunError {
    fn label(&self) -> &'static str {
        match self {
            Self::Runtime { .. } => "runtime",
            Self::Interfaces { .. } => "interfaces",
            Self::Bind { .. } => "bind",
            Self::Output { .. } => "output",
            Self::Application { source } => source.label(),
        }
    }
}

fn execute(
    Options { local, trial }: Options,
    record: &RefCell<field::Record>,
    stop: impl Future<Output = io::Result<()>>,
) -> Result<(), RunError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context(RuntimeSnafu)?;
    tokio::task::LocalSet::new().block_on(&runtime, async move {
        // The binary's listener must be armed before a reader can react
        // to event=bound. Preserve an immediately ready stop exactly once.
        tokio::pin!(stop);
        tokio::select! {
            biased;
            request = &mut stop => {
                request.map_err(|source| field::TrialError::Stop { source }).context(ApplicationSnafu)?;
                return if trial.is_some() {
                    Err(RunError::Application { source: field::TrialError::Interrupted })
                } else {
                    Ok(())
                };
            }
            () = std::future::ready(()) => {}
        }
        let request = if local.ip().is_unspecified() {
            UdpBindingRequest::host(
                if local.is_ipv4() {
                    IpVersions::V4
                } else {
                    IpVersions::V6
                },
                local.port(),
            )
        } else {
            UdpBindingRequest::address(local.ip(), local.port())
        };
        let driver = UdpLinkDriver::new(TokioClock).context(InterfacesSnafu)?;
        let config = match trial.as_ref().map(|trial| &trial.side) {
            Some(Side::Client) => UdpBindingConfig::client(),
            Some(Side::Entity { .. }) | None => UdpBindingConfig::server(),
        };
        let binding = driver
            .bind(&request, config)
            .context(BindSnafu { local })?;
        record.borrow_mut().bound(binding.local_address());
        field::output::line(
            &mut io::stdout().lock(),
            format_args!("event=bound local={}", binding.local_address()),
        )
        .context(OutputSnafu)?;
        match trial {
            Some(trial) => trial.run_until(binding, record, stop).await,
            None => field::serve(binding, stop).await,
        }
        .context(ApplicationSnafu)
    })
}

fn run(role: Role, stop: impl Future<Output = io::Result<()>>) -> ExitCode {
    let options = match parse(role) {
        Ok(Some(options)) => options,
        Ok(None) => {
            return field::output::finish(
                role.help(&mut io::stdout().lock()).context(OutputSnafu),
                &mut io::stderr(),
            );
        }
        Err(error) => {
            let _ = writeln!(
                io::stderr(),
                "{}Usage: {}\nRun with --help for details.",
                Report::from_error(error),
                role.usage()
            );
            return ExitCode::from(2);
        }
    };
    let trial = options.trial.is_some();
    let record = RefCell::new(field::Record::new());
    let result = execute(options, &record, stop);
    if trial {
        field::output::finish_trial(
            &record.into_inner(),
            result,
            RunError::label,
            &mut io::stdout().lock(),
            &mut io::stderr(),
        )
    } else {
        field::output::finish(result, &mut io::stderr())
    }
}
