//! Options of `connect` and `serve` that act on the session itself: the
//! key log, keying material exporters and KeyUpdate.

use std::path::PathBuf;
use std::sync::Arc;

use browntls::{ConnectionCommon, KeyLog, KeyLogFile, SideData};
use clap::Args;

use crate::encoding;
use crate::error::{Error, Result};
use crate::output::Report;

/// Session options shared by `connect` and `serve`.
#[derive(Args, Debug)]
pub(crate) struct SessionArgs {
    /// Append the session secrets to this file in the SSLKEYLOGFILE
    /// format (RFC 9850), for decrypting captured traffic with tools such
    /// as Wireshark. Anyone who can read the file can decrypt the
    /// sessions; a warning is printed to standard error. A new file is
    /// readable by its owner only. Linux only.
    #[arg(long, value_name = "FILE")]
    keylog: Option<PathBuf>,
    /// Derive keying material with this exporter label (RFC 5705, RFC
    /// 9846 §7.5) once the handshake completes, and report it in
    /// hexadecimal (needs `--export-length`).
    #[arg(long, value_name = "LABEL", requires = "export_length")]
    export_label: Option<String>,
    /// Bytes of keying material to export (1 to 1024).
    #[arg(
        long,
        value_name = "BYTES",
        requires = "export_label",
        value_parser = clap::value_parser!(u16).range(1..=1024)
    )]
    export_length: Option<u16>,
    /// The exporter context, in hexadecimal (may be empty: `""`). Without
    /// it no context is used, which TLS 1.2 distinguishes from an empty
    /// one.
    #[arg(long, value_name = "HEX", requires = "export_label")]
    export_context: Option<String>,
    /// Once the handshake completes, send a TLS 1.3 KeyUpdate that asks
    /// the peer to update its keys too (RFC 9846 §4.7.3). An error with
    /// TLS 1.2, which has no KeyUpdate.
    #[arg(long)]
    key_update: bool,
}

/// The warning printed whenever `--keylog` is in effect.
const KEYLOG_WARNING: &str = "warning: --keylog: session secrets are written to the key \
     log; anyone who can read it can decrypt the traffic";

impl SessionArgs {
    /// The key log of `--keylog`, opened (and its warning printed), or
    /// `None` without the option.
    pub(super) fn key_log(&self) -> Result<Option<Arc<dyn KeyLog>>> {
        let Some(path) = &self.keylog else {
            return Ok(None);
        };
        match KeyLogFile::try_from_path(path) {
            Ok(file) => {
                eprintln!("{KEYLOG_WARNING}");
                Ok(Some(Arc::new(file)))
            }
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
                Err(Error::new("--keylog is available on Linux only"))
            }
            Err(e) => Err(Error::new(format!(
                "cannot open the key log {}: {e}",
                path.display()
            ))),
        }
    }

    /// Whether a KeyUpdate is to be sent after the handshake.
    pub(super) fn key_update(&self) -> bool {
        self.key_update
    }

    /// The exporter request of the options, checked, or `None`.
    pub(super) fn exporter(&self) -> Result<Option<Exporter>> {
        let (Some(label), Some(length)) = (&self.export_label, self.export_length) else {
            return Ok(None);
        };
        if label.is_empty() {
            return Err(Error::new("--export-label must not be empty"));
        }
        let context = match &self.export_context {
            None => None,
            Some(hex) => Some(
                encoding::decode_hex(hex)
                    .ok_or_else(|| Error::new("--export-context is not hexadecimal"))?,
            ),
        };
        Ok(Some(Exporter {
            label: label.as_bytes().to_vec(),
            context,
            length: usize::from(length),
        }))
    }
}

/// A keying material exporter request.
#[derive(Debug)]
pub(super) struct Exporter {
    label: Vec<u8>,
    context: Option<Vec<u8>>,
    length: usize,
}

impl Exporter {
    /// Derives the keying material of the established session `conn`.
    pub(super) fn derive<SD: SideData>(&self, conn: &ConnectionCommon<SD>) -> Result<Vec<u8>> {
        conn.export_keying_material(vec![0u8; self.length], &self.label, self.context.as_deref())
            .map_err(|e| Error::new(format!("cannot export keying material: {e}")))
    }

    /// The length, label and context, for connections of other types.
    pub(super) fn parts(&self) -> (usize, &[u8], Option<&[u8]>) {
        (self.length, &self.label, self.context.as_deref())
    }
}

/// What the session options did once the handshake completed.
#[derive(Debug, Default)]
pub(super) struct SessionOutcome {
    /// The exported keying material.
    pub(super) exported: Option<Vec<u8>>,
    /// Whether a KeyUpdate was sent.
    pub(super) key_update_sent: bool,
}

impl SessionOutcome {
    /// Adds the outcome to a session report.
    pub(super) fn add_to(&self, mut report: Report) -> Report {
        if let Some(material) = &self.exported {
            report = report.str("Exported keying material", encoding::hex(material));
        }
        if self.key_update_sent {
            report = report.str("KeyUpdate", "sent");
        }
        report
    }

    /// The outcome for a one-line log, starting with a space, or nothing.
    pub(super) fn summary(&self) -> String {
        let mut out = String::new();
        if let Some(material) = &self.exported {
            out.push_str(" export ");
            out.push_str(&encoding::hex(material));
        }
        if self.key_update_sent {
            out.push_str(" KeyUpdate sent");
        }
        out
    }
}
