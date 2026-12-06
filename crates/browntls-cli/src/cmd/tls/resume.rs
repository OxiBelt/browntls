//! `connect --resume` and `--early-data`: a second connection that
//! resumes the session of the first, optionally sending 0-RTT data.

use std::num::NonZeroUsize;
use std::sync::Arc;

use browntls::tokio::client::TlsStream;
use browntls::tokio::{EarlyDataOutcome, RejectedEarlyDataPolicy, TlsConnector};
use browntls::{ClientConfig, HandshakeKind};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use super::connect::Target;
use crate::error::{Error, Result};
use crate::output::Report;

/// The 0-RTT data of `--early-data`.
#[derive(Debug)]
pub(super) struct EarlyData {
    data: Vec<u8>,
    /// Its length, which bounds what the stream keeps to send again.
    len: NonZeroUsize,
}

impl EarlyData {
    /// Early data of `data`, which must not be empty.
    pub(super) fn new(data: Vec<u8>) -> Result<Self> {
        let len = NonZeroUsize::new(data.len())
            .ok_or_else(|| Error::new("--early-data file is empty"))?;
        Ok(Self { data, len })
    }

    /// Connects with 0-RTT enabled, writes the data as early data (as much
    /// as the session allows; the rest after the handshake), and completes
    /// the handshake. Data the server declines is sent again once the
    /// handshake completes, unless the ALPN protocol changed.
    pub(super) async fn connect(
        &self,
        target: &Target<'_>,
        config: Arc<ClientConfig>,
    ) -> Result<(TlsStream<TcpStream>, Option<EarlyDataOutcome>)> {
        let connector = TlsConnector::from(config)
            .early_data(true)
            .rejected_early_data_policy(RejectedEarlyDataPolicy::ResendIfSameAlpn {
                max_bytes: self.len,
            });
        let mut tls = target.handshake(connector).await?;
        let early = async {
            tls.write_all(&self.data).await?;
            tls.finish_early_data().await
        };
        let outcome = tokio::time::timeout(target.limit, early)
            .await
            .map_err(|_| Error::new(format!("no handshake within {} s", target.timeout)))?
            .map_err(|e| Error::new(format!("cannot send the early data: {e}")))?;
        if let EarlyDataOutcome::Rejected { unresent_bytes, .. } = outcome
            && unresent_bytes > 0
        {
            // The ALPN protocol changed: the data is not sent again.
            tls.acknowledge_rejected_early_data();
        }
        Ok((tls, Some(outcome)))
    }
}

/// Adds the first handshake of `--resume` and the early data outcome to
/// the report of the second connection.
pub(super) fn report(
    report: Report,
    first: Option<HandshakeKind>,
    early: Option<EarlyDataOutcome>,
) -> Report {
    let report = report.str(
        "First handshake",
        first.map_or_else(|| "(none)".to_owned(), |k| format!("{k:?}")),
    );
    let Some(early) = early else {
        return report;
    };
    let early = match early {
        EarlyDataOutcome::NoEarlyBytes => {
            "not sent (the session allows none; sent after the handshake)".to_owned()
        }
        EarlyDataOutcome::Accepted { early_bytes } => format!("accepted ({early_bytes} bytes)"),
        EarlyDataOutcome::Rejected {
            early_bytes,
            resent_bytes,
            unresent_bytes,
        } => format!(
            "rejected ({early_bytes} bytes; {resent_bytes} sent again after the handshake, \
             {unresent_bytes} dropped)"
        ),
        other => format!("{other:?}"),
    };
    report.str("Early data", early)
}
