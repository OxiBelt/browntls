#![allow(clippy::unwrap_used, clippy::panic)]

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Wake;

use super::*;

type Acquire<'a> = Pin<Box<dyn Future<Output = Result<SmartQueryPermit, PoolError>> + 'a>>;

/// A pool of one permit, and that permit.
fn in_use(order: PriorityOrder, max_waiting: Option<usize>) -> (SmartQueryPool, SmartQueryPermit) {
    let queries = SmartQueryPool::new(QueryOptions {
        max_running: NonZeroUsize::MIN,
        max_waiting,
        order,
    });
    let Entered::Now(permit) = queries.enter(0).unwrap() else {
        panic!("the permit was free");
    };
    (queries, permit)
}

fn poll(acquire: &mut Acquire<'_>) -> Poll<Result<SmartQueryPermit, PoolError>> {
    acquire
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
}

/// The priorities of `queries`, in the order in which they get the permit
/// once `permit` is given back.
fn turns(queries: &SmartQueryPool, permit: SmartQueryPermit, priorities: &[i64]) -> Vec<i64> {
    let mut waiting: Vec<(i64, Acquire<'_>)> = priorities
        .iter()
        .map(|&priority| (priority, Box::pin(queries.acquire(priority)) as Acquire<'_>))
        .collect();
    for (_, acquire) in &mut waiting {
        assert!(poll(acquire).is_pending());
    }
    assert_eq!(queries.waiting(), priorities.len());
    drop(permit);
    let mut order = Vec::new();
    while !waiting.is_empty() {
        // One permit: one query at a time, with the others still waiting.
        let mut ready = None;
        for (i, (_, acquire)) in waiting.iter_mut().enumerate() {
            if let Poll::Ready(permit) = poll(acquire) {
                ready = Some((i, permit.unwrap()));
                break;
            }
        }
        let (i, permit) = ready.unwrap();
        assert_eq!(queries.waiting(), waiting.len() - 1);
        order.push(waiting.remove(i).0);
        drop(permit);
    }
    assert_eq!((queries.running(), queries.waiting()), (0, 0));
    order
}

#[test]
fn the_largest_number_goes_first_by_default() {
    let (queries, permit) = in_use(PriorityOrder::default(), None);
    let order = turns(&queries, permit, &[1, 10, i64::MIN, 5, i64::MAX, 10, -5]);
    assert_eq!(order, [i64::MAX, 10, 10, 5, 1, -5, i64::MIN]);
}

#[test]
fn the_smallest_number_goes_first_in_ascending_order() {
    let (queries, permit) = in_use(PriorityOrder::Ascending, None);
    let order = turns(&queries, permit, &[1, 10, i64::MIN, 5, i64::MAX, 10, -5]);
    assert_eq!(order, [i64::MIN, -5, 1, 5, 10, 10, i64::MAX]);
}

#[test]
fn queries_of_one_priority_go_in_the_order_they_came() {
    let (queries, permit) = in_use(PriorityOrder::default(), None);
    let mut first = Box::pin(queries.acquire(3)) as Acquire<'_>;
    let mut second = Box::pin(queries.acquire(3)) as Acquire<'_>;
    assert!(poll(&mut first).is_pending());
    assert!(poll(&mut second).is_pending());
    drop(permit);
    assert!(poll(&mut second).is_pending());
    let Poll::Ready(Ok(permit)) = poll(&mut first) else {
        panic!("the first query has the permit");
    };
    drop(permit);
    assert!(matches!(poll(&mut second), Poll::Ready(Ok(_))));
}

#[test]
fn a_full_queue_refuses_whatever_the_priority() {
    let (queries, permit) = in_use(PriorityOrder::default(), Some(1));
    let mut waiting = Box::pin(queries.acquire(0)) as Acquire<'_>;
    assert!(poll(&mut waiting).is_pending());
    let mut refused = Box::pin(queries.acquire(i64::MAX)) as Acquire<'_>;
    assert!(matches!(
        poll(&mut refused),
        Poll::Ready(Err(PoolError::Full))
    ));
    drop(permit);
    assert!(matches!(poll(&mut waiting), Poll::Ready(Ok(_))));
}

#[test]
fn free_permits_are_taken_at_once() {
    let queries = SmartQueryPool::new(QueryOptions {
        max_running: NonZeroUsize::new(2).unwrap(),
        max_waiting: Some(0),
        order: PriorityOrder::default(),
    });
    let mut first = Box::pin(queries.acquire(0)) as Acquire<'_>;
    let mut second = Box::pin(queries.acquire(0)) as Acquire<'_>;
    let (Poll::Ready(Ok(a)), Poll::Ready(Ok(b))) = (poll(&mut first), poll(&mut second)) else {
        panic!("two permits are free");
    };
    assert_eq!((queries.running(), queries.waiting()), (2, 0));
    drop((a, b));
    assert_eq!(queries.running(), 0);
}

#[test]
fn a_query_that_leaves_passes_its_permit_on() {
    let (queries, permit) = in_use(PriorityOrder::default(), None);
    let mut first = Box::pin(queries.acquire(2)) as Acquire<'_>;
    let mut second = Box::pin(queries.acquire(1)) as Acquire<'_>;
    let mut third = Box::pin(queries.acquire(0)) as Acquire<'_>;
    for acquire in [&mut first, &mut second, &mut third] {
        assert!(poll(acquire).is_pending());
    }
    // `second` leaves while it waits, `first` after it was handed the
    // permit and before it took it.
    drop(second);
    assert_eq!(queries.waiting(), 2);
    drop(permit);
    assert_eq!((queries.running(), queries.waiting()), (1, 1));
    drop(first);
    assert!(matches!(poll(&mut third), Poll::Ready(Ok(_))));
    assert_eq!((queries.running(), queries.waiting()), (0, 0));
}

/// Counts its wakes.
#[derive(Default)]
struct Count(AtomicUsize);

impl Wake for Count {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn the_grant_wakes_both_places_and_either_takes_the_permit() {
    let (queries, permit) = in_use(PriorityOrder::default(), None);
    let Entered::Waiting(mut waiting) = queries.enter(0).unwrap() else {
        panic!("the permit is in use");
    };
    let (read, write) = (Arc::new(Count::default()), Arc::new(Count::default()));
    let (read_waker, write_waker) = (Waker::from(read.clone()), Waker::from(write.clone()));
    assert!(
        waiting
            .poll(&Context::from_waker(&read_waker), 0)
            .is_pending()
    );
    assert!(
        waiting
            .poll(&Context::from_waker(&write_waker), 1)
            .is_pending()
    );
    drop(permit);
    assert_eq!(read.0.load(Ordering::Relaxed), 1);
    assert_eq!(write.0.load(Ordering::Relaxed), 1);
    assert!(
        waiting
            .poll(&Context::from_waker(&write_waker), 1)
            .is_ready()
    );
}

#[test]
fn leaving_wakes_the_tasks_that_wait_in_the_place() {
    let (queries, _permit) = in_use(PriorityOrder::default(), None);
    let Entered::Waiting(mut waiting) = queries.enter(0).unwrap() else {
        panic!("the permit is in use");
    };
    let count = Arc::new(Count::default());
    let waker = Waker::from(count.clone());
    assert!(waiting.poll(&Context::from_waker(&waker), 0).is_pending());
    drop(waiting);
    assert_eq!(count.0.load(Ordering::Relaxed), 1);
    assert_eq!(queries.waiting(), 0);
}

#[test]
fn a_waker_that_panics_holds_nobody_up() {
    /// The payload of a panic that panics again when it is dropped.
    struct Payload;
    impl Drop for Payload {
        fn drop(&mut self) {
            panic!("in the payload");
        }
    }
    struct Panics;
    impl Wake for Panics {
        fn wake(self: Arc<Self>) {
            std::panic::panic_any(Payload);
        }
    }
    let (queries, permit) = in_use(PriorityOrder::default(), None);
    let mut first = Box::pin(queries.acquire(1)) as Acquire<'_>;
    let mut second = Box::pin(queries.acquire(0)) as Acquire<'_>;
    let waker = Waker::from(Arc::new(Panics));
    assert!(
        first
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    assert!(poll(&mut second).is_pending());
    drop(permit);
    assert_eq!((queries.running(), queries.waiting()), (1, 1));
    drop(first);
    assert!(matches!(poll(&mut second), Poll::Ready(Ok(_))));
    assert_eq!((queries.running(), queries.waiting()), (0, 0));
}

#[test]
fn permits_cross_threads() {
    let queries = SmartQueryPool::new(QueryOptions {
        max_running: NonZeroUsize::new(3).unwrap(),
        ..QueryOptions::default()
    });
    let running = Arc::new(AtomicUsize::new(0));
    let threads: Vec<_> = (0..8)
        .map(|i| {
            let (queries, running) = (queries.clone(), running.clone());
            std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap();
                for _ in 0..200 {
                    let permit = runtime.block_on(queries.acquire(i)).unwrap();
                    assert!(running.fetch_add(1, Ordering::SeqCst) < 3);
                    std::thread::yield_now();
                    running.fetch_sub(1, Ordering::SeqCst);
                    drop(permit);
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!((queries.running(), queries.waiting()), (0, 0));
}
