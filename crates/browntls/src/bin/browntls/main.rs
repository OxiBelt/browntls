//! `browntls`: a command-line tool for keys, certificates, digests,
//! random bytes and TLS connections, built on the browntls libraries.
//!
//! Commands are grouped by the object they act on (`browntls key
//! generate`, `browntls key inspect`), take long `--options`, read `-` as
//! standard input and print reports as text or, with `--format json`, as
//! JSON. `browntls completions <shell>` prints a completion script.

#![deny(unsafe_code)]

mod cmd;
mod der;
mod encoding;
mod error;
mod hash;
mod io;
mod key;
mod output;
mod text;
mod x509;

use std::process::ExitCode;

use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;

/// browntls: keys, certificates, digests, random bytes and TLS connections
/// from the browntls libraries.
#[derive(Parser, Debug)]
#[command(name = "browntls", version, about, long_about = None)]
#[command(propagate_version = true, arg_required_else_help = true)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Generate, convert, inspect and use private and public keys.
    #[command(subcommand)]
    Key(cmd::key::KeyCommand),
    /// Create and inspect certification requests (PKCS #10).
    #[command(subcommand)]
    Csr(cmd::csr::CsrCommand),
    /// Create, issue and inspect X.509 certificates.
    #[command(subcommand)]
    Cert(cmd::cert::CertCommand),
    /// Create and inspect certificate revocation lists.
    #[command(subcommand)]
    Crl(cmd::crl::CrlCommand),
    /// Make, sign, verify and fetch OCSP requests and responses.
    #[command(subcommand)]
    Ocsp(cmd::ocsp::OcspCommand),
    /// Make and inspect Encrypted Client Hello keys and configurations.
    #[command(subcommand)]
    Ech(cmd::ech::EchCommand),
    /// Compute message digests of files.
    Digest(cmd::digest::DigestArgs),
    /// Print random bytes from the operating system.
    Rand(cmd::rand::RandArgs),
    /// Connect to a TLS server, show the session and exchange data.
    Connect(cmd::tls::connect::ConnectArgs),
    /// Accept TLS connections and echo, answer HTTP or relay standard
    /// I/O.
    Serve(cmd::tls::serve::ServeArgs),
    /// Print a shell completion script.
    Completions {
        /// The shell.
        #[arg(value_enum)]
        shell: Shell,
    },
}

fn run(cli: Cli) -> error::Result<()> {
    match cli.command {
        Command::Key(command) => cmd::key::run(&command),
        Command::Csr(command) => cmd::csr::run(&command),
        Command::Cert(command) => cmd::cert::run(&command),
        Command::Crl(command) => cmd::crl::run(&command),
        Command::Ocsp(command) => cmd::ocsp::run(&command),
        Command::Ech(command) => cmd::ech::run(&command),
        Command::Digest(args) => cmd::digest::run(&args),
        Command::Rand(args) => cmd::rand::run(&args),
        Command::Connect(args) => cmd::tls::connect::run(&args),
        Command::Serve(args) => cmd::tls::serve::run(&args),
        Command::Completions { shell } => {
            let mut out = Vec::new();
            clap_complete::generate(shell, &mut Cli::command(), "browntls", &mut out);
            io::write_stdout(&out)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("browntls: {e}");
            ExitCode::from(e.status())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_definition_is_consistent() {
        Cli::command().debug_assert();
    }
}
