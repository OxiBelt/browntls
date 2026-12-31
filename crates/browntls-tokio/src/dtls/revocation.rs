//! Live OCSP lookups of the DTLS adapters: answers a connection's query
//! from the fetcher of its endpoint, without stopping its reads and timers.

use std::task::{Context, Poll};
use std::time::Duration;

use browntls_core::dtls::ConnectionCommon;
use browntls_core::{Error, SideData};

use crate::common::{RevocationSource, StatusAnswers};

/// The answer on its way to one connection, kept with it: a cancelled
/// operation leaves the fetch for the next one, and dropping the connection
/// drops the fetch.
pub(super) type Lookup = Option<StatusAnswers>;

/// Fetches the answer to the query `conn` waits on, if it waits on one, and
/// gives it to the connection, which then goes on with the messages it
/// held back. `Pending` while the fetch runs; it then wakes `cx`.
pub(super) fn poll_answer<D: SideData>(
    source: &RevocationSource,
    lookup: &mut Lookup,
    conn: &mut ConnectionCommon<D>,
    cx: &mut Context<'_>,
    now: impl FnOnce() -> Duration,
) -> Poll<Result<(), Error>> {
    let Some(query) = conn.pending_revocation() else {
        return Poll::Ready(Ok(()));
    };
    let id = query.id();
    let response = ready!(
        lookup
            .get_or_insert_with(|| source.status_answers())
            .poll_response(cx, query)
    );
    let result = conn.resolve_peer_revocation(id, response, now());
    if let Some(mut answered) = lookup.take() {
        answered.settled(result.is_ok());
    }
    Poll::Ready(result)
}
