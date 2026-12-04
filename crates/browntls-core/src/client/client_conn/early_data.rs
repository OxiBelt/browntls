//! Client 0-RTT state shared by the connection APIs.

use alloc::vec::Vec;

use crate::log::trace;

/// Where 0-RTT stands on a client connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EarlyDataState {
    /// Not offered (no ticket allowing it, or disabled by configuration).
    Disabled,
    /// Offered in the ClientHello; the server has not answered yet.
    Ready,
    /// The server accepted it; EndOfEarlyData is still to be sent.
    Accepted,
    /// Accepted, and EndOfEarlyData has been sent.
    AcceptedFinished,
    /// The server declined it (or a HelloRetryRequest made it moot).
    Rejected,
}

/// The client's 0-RTT bookkeeping.
#[derive(Debug)]
pub(in crate::client) struct EarlyData {
    state: EarlyDataState,
    /// How many more bytes the server's `max_early_data_size` allows.
    pub(super) left: usize,
    pub(super) alpn: Option<Vec<u8>>,
}

impl EarlyData {
    pub(super) fn new() -> Self {
        Self {
            state: EarlyDataState::Disabled,
            left: 0,
            alpn: None,
        }
    }

    /// Whether early data is being, or may still be, sent.
    pub(in crate::client) fn is_enabled(&self) -> bool {
        matches!(self.state, EarlyDataState::Ready | EarlyDataState::Accepted)
    }

    pub(in crate::client) fn is_accepted(&self) -> bool {
        matches!(
            self.state,
            EarlyDataState::Accepted | EarlyDataState::AcceptedFinished
        )
    }

    pub(in crate::client) fn enable(&mut self, max_data: usize, alpn: Option<&[u8]>) {
        debug_assert_eq!(self.state, EarlyDataState::Disabled);
        self.state = EarlyDataState::Ready;
        self.left = max_data;
        self.alpn = alpn.map(<[u8]>::to_vec);
    }

    pub(in crate::client) fn rejected(&mut self) {
        trace!("EarlyData rejected");
        self.state = EarlyDataState::Rejected;
    }

    pub(in crate::client) fn accepted(&mut self) {
        trace!("EarlyData accepted");
        debug_assert_eq!(self.state, EarlyDataState::Ready);
        self.state = EarlyDataState::Accepted;
    }

    pub(in crate::client) fn finished(&mut self) {
        trace!("EarlyData finished");
        debug_assert_eq!(self.state, EarlyDataState::Accepted);
        self.state = EarlyDataState::AcceptedFinished;
    }

    /// How many of `sz` bytes may still be sent as early data, or `None`
    /// once no more may be sent at all.
    pub(super) fn check_write(&mut self, sz: usize) -> Option<usize> {
        match self.state {
            EarlyDataState::Ready | EarlyDataState::Accepted => {
                let take = sz.min(self.left);
                self.left -= take;
                Some(take)
            }
            EarlyDataState::Disabled
            | EarlyDataState::Rejected
            | EarlyDataState::AcceptedFinished => None,
        }
    }
}
