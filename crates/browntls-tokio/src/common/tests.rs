use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use super::{StreamState, TlsState};

#[test]
fn shutting_down_both_directions_in_either_order_closes_the_stream() {
    let mut state = TlsState::Stream;
    state.shutdown_read();
    assert_eq!(state, TlsState::ReadShutdown);
    assert!(!state.readable() && state.writeable());
    state.shutdown_write();
    assert_eq!(state, TlsState::FullyShutdown);

    let mut state = TlsState::Stream;
    state.shutdown_write();
    assert_eq!(state, TlsState::WriteShutdown);
    assert!(state.readable() && !state.writeable());
    state.shutdown_read();
    assert_eq!(state, TlsState::FullyShutdown);
    assert!(!state.readable() && !state.writeable());
}

#[test]
fn a_deferred_write_error_wakes_a_parked_reader_without_transport_progress() {
    #[derive(Default)]
    struct Counter(AtomicUsize);

    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let count = Arc::new(Counter::default());
    let mut state = StreamState::new(
        super::RevocationSource::default().for_stream(),
        Default::default(),
    );
    state.read_waker = Some(Waker::from(count.clone()));
    state.deferred_write_error = Some(io::ErrorKind::Interrupted.into());
    let cx = Context::from_waker(Waker::noop());

    assert!(matches!(
        state.settle(&cx, false, Poll::Ready(Ok(7))),
        Poll::Ready(Ok(7))
    ));
    assert_eq!(count.0.load(Ordering::SeqCst), 1);
    assert!(state.read_waker.is_none());
    assert!(matches!(
        state.check_write_error(),
        Err(err) if err.kind() == io::ErrorKind::Interrupted
    ));
    assert!(state.check_write_error().is_ok());
}
