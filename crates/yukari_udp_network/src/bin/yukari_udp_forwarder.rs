#![forbid(unsafe_code)]

//! Runs a [`Forwarder`] on one UDP socket, for tests only.

use std::{
    env,
    ffi::OsString,
    io::{self, Write},
    net::{AddrParseError, SocketAddr, UdpSocket},
    process::ExitCode,
    sync::mpsc::{self, SyncSender},
    thread,
};

use snafu::{OptionExt, Report, ResultExt, Snafu, ensure};
use yukari_udp_network::{
    forwarder::{Disposition, Event, Forwarder, ReceiveError},
    registration::{MAX_TOKEN_LEN, REGISTRATION_PREFIX, RegistrationToken, RegistrationTokenError},
};

const TOKEN_VARIABLE: &str = "YUKARI_FORWARDER_TOKEN";
/// How many lines of the log may wait for standard error.
const WAITING_LINES: usize = 1024;

/// Why the arguments or the environment cannot be used.
#[derive(Debug, Snafu)]
enum UsageError {
    #[snafu(display("no address to listen on; give one such as 0.0.0.0:4433"))]
    MissingAddress,
    #[snafu(display("--listen has no value; follow it with an address such as 0.0.0.0:4433"))]
    MissingListenValue,
    #[snafu(display("more than one address to listen on; give only one"))]
    RepeatedAddress,
    #[snafu(display("unknown option {option}; the only options are --listen and --help"))]
    UnknownOption { option: String },
    #[snafu(display("{argument:?} is not valid Unicode; give an address such as 0.0.0.0:4433"))]
    NotUnicode { argument: OsString },
    #[snafu(display(
        "cannot listen on {value:?}; give an IP address and a port, such as 0.0.0.0:4433 or [::]:4433"
    ))]
    InvalidAddress {
        value: String,
        source: AddrParseError,
    },
    #[snafu(display("{TOKEN_VARIABLE} is not set; set it to the token registrations must carry"))]
    MissingToken,
    #[snafu(display("cannot use the value of {TOKEN_VARIABLE}"))]
    InvalidToken { source: RegistrationTokenError },
}

/// Why the forwarder stopped or never started.
#[derive(Debug, Snafu)]
enum RunError {
    #[snafu(display("cannot listen on {address}; give an address of this host with a free port"))]
    Bind {
        address: SocketAddr,
        source: io::Error,
    },
    #[snafu(display("cannot read the address of the socket"))]
    LocalAddress { source: io::Error },
    #[snafu(display("cannot write the listening address to standard output"))]
    Announce { source: io::Error },
    #[snafu(display("the forwarder stopped"))]
    Forward { source: ReceiveError },
}

enum Command {
    Help,
    Listen(SocketAddr),
}

fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Command, UsageError> {
    let mut arguments = arguments.into_iter().map(|argument| {
        argument
            .into_string()
            .map_err(|argument| NotUnicodeSnafu { argument }.build())
    });
    let mut address = None;
    while let Some(argument) = arguments.next().transpose()? {
        let value = match argument.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--listen" => arguments
                .next()
                .transpose()?
                .context(MissingListenValueSnafu)?,
            option if option.starts_with('-') => return UnknownOptionSnafu { option }.fail(),
            _ => argument,
        };
        ensure!(address.is_none(), RepeatedAddressSnafu);
        address = Some(
            value
                .parse()
                .context(InvalidAddressSnafu { value: &value })?,
        );
    }
    address.map(Command::Listen).context(MissingAddressSnafu)
}

fn token() -> Result<RegistrationToken, UsageError> {
    let value = env::var_os(TOKEN_VARIABLE).context(MissingTokenSnafu)?;
    RegistrationToken::new(value.into_encoded_bytes()).context(InvalidTokenSnafu)
}

fn help() -> String {
    format!(
        "Passes UDP datagrams between two sides of a test, without reading them. For tests only.

Usage: yukari_udp_forwarder <ADDRESS>
       yukari_udp_forwarder --listen <ADDRESS>

Arguments:
  <ADDRESS>  IP address and port to listen on, such as 0.0.0.0:4433; port 0 picks a free one

Options:
  -h, --help  Print this help

Environment:
  {TOKEN_VARIABLE}  Token a registration must carry, 1 to {MAX_TOKEN_LEN} bytes

The accepting side registers by sending \"{prefix}\" followed by the token.
Any other sender is the connecting side.
",
        prefix = REGISTRATION_PREFIX.escape_ascii(),
    )
}

/// Writes a line of the log. The forwarder goes on if standard error is gone.
fn log(line: std::fmt::Arguments<'_>) {
    let _ = writeln!(io::stderr(), "{line}");
}

/// Starts a thread that writes the lines it is sent, so that forwarding does
/// not wait for whoever reads standard error.
fn start_log() -> SyncSender<String> {
    let (sender, lines) = mpsc::sync_channel::<String>(WAITING_LINES);
    thread::spawn(move || {
        for line in lines {
            log(format_args!("{line}"));
        }
    });
    sender
}

/// The line of the log for an event, if it has one.
fn describe(event: Event) -> Option<String> {
    match event {
        Event::Received {
            source,
            disposition,
        } => match disposition {
            Disposition::Registered => Some(format!("registered the entity at {source}")),
            Disposition::RegistrationRejected => Some(format!(
                "rejected a registration from {source}: wrong token"
            )),
            Disposition::FromClient {
                new_client: true, ..
            } => Some(format!("the client is now {source}")),
            Disposition::FromClient {
                new_client: false, ..
            }
            | Disposition::FromEntity { .. } => None,
        },
        Event::SendFailed { to, error } => Some(format!("dropped a datagram to {to}: {error}")),
    }
}

fn run(address: SocketAddr, token: RegistrationToken) -> Result<!, RunError> {
    let socket = UdpSocket::bind(address).context(BindSnafu { address })?;
    let local = socket.local_addr().context(LocalAddressSnafu)?;
    let mut output = io::stdout().lock();
    writeln!(output, "listening on {local}")
        .and_then(|()| output.flush())
        .context(AnnounceSnafu)?;
    drop(output);
    let lines = start_log();
    Forwarder::new(token)
        .run(&socket, |event| {
            if let Some(line) = describe(event) {
                // A line that finds too many others waiting is lost.
                let _ = lines.try_send(line);
            }
        })
        .context(ForwardSnafu)
}

fn usage_failure(error: UsageError) -> ExitCode {
    log(format_args!(
        "error: {}\nrun with --help for usage",
        Report::from_error(error).to_string().trim_end()
    ));
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let address = match parse(env::args_os().skip(1)) {
        Ok(Command::Listen(address)) => address,
        Ok(Command::Help) => {
            if let Err(error) = io::stdout().write_all(help().as_bytes()) {
                log(format_args!("could not write help: {error}"));
                return ExitCode::FAILURE;
            }
            return ExitCode::SUCCESS;
        }
        Err(error) => return usage_failure(error),
    };
    let token = match token() {
        Ok(token) => token,
        Err(error) => return usage_failure(error),
    };
    let Err(error) = run(address, token);
    log(format_args!(
        "error: {}",
        Report::from_error(error).to_string().trim_end()
    ));
    ExitCode::FAILURE
}
