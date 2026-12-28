//! Field events share one fallible sink per trial. Latch the first failure
//! so that synchronous observations can finish recording committed state.
use super::{Record, Result, TrialError};
use snafu::Report;
use std::process::ExitCode;
use std::{
    cell::RefCell,
    fmt,
    io::{self, Write},
};

pub(crate) fn line(writer: &mut impl Write, message: fmt::Arguments<'_>) -> io::Result<()> {
    writeln!(writer, "{message}")?;
    writer.flush()
}

// The CLI uses the same route for a successful trial and a failed one.
// Keep the original trial failure when reporting a second I/O error.
pub(crate) fn finish_trial<E: std::error::Error>(
    record: &Record,
    result: std::result::Result<(), E>,
    label: impl FnOnce(&E) -> &'static str,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> ExitCode {
    let failure = result.as_ref().err().map(label);
    if let Err(source) = record.write_result(stdout, failure) {
        let _ = record.write_result(stderr, failure.or(Some("output")));
        if let Err(error) = result {
            let _ = writeln!(stderr, "event=error {}", Report::from_error(error));
        }
        return finish(Err(TrialError::Output { source }), stderr);
    }
    finish(result, stderr)
}

pub(crate) fn finish<E: std::error::Error>(
    result: std::result::Result<(), E>,
    stderr: &mut impl Write,
) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(stderr, "event=error {}", Report::from_error(error));
            ExitCode::FAILURE
        }
    }
}

// The sink is the I/O boundary. Erasing it here keeps the transport and
// record independent of the output destination chosen by the host.
pub(super) struct Events {
    writer: RefCell<Box<dyn Write>>,
    error: RefCell<Option<io::Error>>,
}

impl fmt::Debug for Events {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Events")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl Events {
    pub(super) fn new(writer: impl Write + 'static) -> Self {
        Self {
            writer: RefCell::new(Box::new(writer)),
            error: RefCell::new(None),
        }
    }
    pub(super) fn emit(&self, message: fmt::Arguments<'_>) {
        if self.error.borrow().is_none() {
            self.error
                .replace(line(&mut *self.writer.borrow_mut(), message).err());
        }
    }
    pub(super) fn check(&self) -> Result<()> {
        match self.error.take() {
            Some(source) => Err(TrialError::Output { source }),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn successful_trial_with_only_final_stdout_broken_reports_output_failure_once() {
        let mut record = Record::new();
        record.events = Events::new(Vec::<u8>::new());
        record.connected();
        record.events.check().unwrap();

        let (reader, mut stdout) = io::pipe().unwrap();
        drop(reader);
        let mut stderr = Vec::new();
        let code = finish_trial(&record, Ok(()), TrialError::label, &mut stdout, &mut stderr);
        assert_eq!(code, ExitCode::from(1));
        let text = String::from_utf8(stderr).unwrap();
        let mut results = text
            .lines()
            .filter(|line| line.starts_with("event=result "));
        let line = results.next().expect("missing fallback record");
        assert!(
            line.contains("status=error stage=Traversal reason=output "),
            "{text}"
        );
        assert_eq!(results.next(), None, "{text}");
        assert!(
            text.lines().any(|line| line.starts_with("event=error ")),
            "{text}"
        );
    }
}
