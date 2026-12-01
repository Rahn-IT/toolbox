use std::{
    collections::{BTreeMap, VecDeque},
    future::Future,
    net::SocketAddr,
    sync::OnceLock,
    time::Duration,
};

use futures_util::{FutureExt, StreamExt, future::BoxFuture, stream::FuturesUnordered};
use tokio::{
    sync::{mpsc, oneshot},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use super::Error;

const QUEUE_SIZE: usize = 128;
const MAX_ACTIVE: usize = 32;
const PER_RESOLVER: usize = 4;
const START_INTERVAL: Duration = Duration::from_millis(100);
pub(super) const TIMEOUT: Duration = Duration::from_secs(3);

static WORKER: OnceLock<Result<Worker, Error>> = OnceLock::new();

struct Worker {
    sender: mpsc::Sender<Job>,
    shutdown: CancellationToken,
}

struct Job {
    resolver: SocketAddr,
    cancel: CancellationToken,
    work: BoxFuture<'static, ()>,
}

struct Resolver {
    active: usize,
    next_start: Instant,
}

pub(super) fn start() -> Result<(), Error> {
    shared().map(|_| ())
}

fn shared() -> Result<&'static Worker, Error> {
    WORKER
        .get_or_init(|| {
            // A dedicated runtime keeps the application-wide worker independent of
            // individual iced tasks and their cancellation.
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| Error::Worker(error.to_string()))?;
            let (sender, receiver) = mpsc::channel(QUEUE_SIZE);
            let shutdown = CancellationToken::new();
            let stop = shutdown.clone();
            std::thread::Builder::new()
                .name("dns-worker".into())
                .spawn(move || runtime.block_on(run(receiver, stop)))
                .map_err(|error| Error::Worker(error.to_string()))?;
            Ok(Worker { sender, shutdown })
        })
        .as_ref()
        .map_err(Clone::clone)
}

pub(super) fn shutdown() {
    if let Some(Ok(worker)) = WORKER.get() {
        worker.shutdown.cancel();
    }
}

pub(super) async fn request<T: Send + 'static>(
    resolver: SocketAddr,
    exchange: impl Future<Output = Result<T, Error>> + Send + 'static,
) -> Result<T, Error> {
    submit(&shared()?.sender, resolver, exchange, TIMEOUT).await
}

async fn submit<T: Send + 'static>(
    sender: &mpsc::Sender<Job>,
    resolver: SocketAddr,
    exchange: impl Future<Output = Result<T, Error>> + Send + 'static,
    timeout: Duration,
) -> Result<T, Error> {
    let (reply, receive) = oneshot::channel();
    let cancel = CancellationToken::new();
    let _cancel_on_drop = cancel.clone().drop_guard();
    let stop = cancel.clone();
    let work = async move {
        tokio::select! {
            biased;
            _ = stop.cancelled() => {},
            result = tokio::time::timeout(timeout, exchange) => {
                let result = result.unwrap_or(Err(Error::Timeout));
                let _ = reply.send(result);
            }
        }
    }
    .boxed();
    sender
        .send(Job {
            resolver,
            cancel,
            work,
        })
        .await
        .map_err(|_| Error::Unavailable)?;
    receive.await.map_err(|_| Error::Unavailable)?
}

async fn run(mut receiver: mpsc::Receiver<Job>, shutdown: CancellationToken) {
    let mut pending = VecDeque::<Job>::new();
    let mut resolvers = BTreeMap::<SocketAddr, Resolver>::new();
    let mut active = FuturesUnordered::<BoxFuture<'static, SocketAddr>>::new();
    let mut closed = false;
    loop {
        pending.retain(|job| !job.cancel.is_cancelled());
        let now = Instant::now();
        resolvers.retain(|address, state| {
            state.active > 0
                || state.next_start > now
                || pending.iter().any(|job| job.resolver == *address)
        });
        while active.len() < MAX_ACTIVE {
            let Some(index) = pending.iter().position(|job| {
                resolvers.get(&job.resolver).is_none_or(|state| {
                    state.active < PER_RESOLVER && state.next_start <= Instant::now()
                })
            }) else {
                break;
            };
            let job = pending
                .remove(index)
                .expect("index belongs to pending queue");
            let state = resolvers.entry(job.resolver).or_insert(Resolver {
                active: 0,
                next_start: Instant::now(),
            });
            state.active += 1;
            state.next_start = Instant::now() + START_INTERVAL;
            active.push(
                async move {
                    job.work.await;
                    job.resolver
                }
                .boxed(),
            );
        }
        if closed && pending.is_empty() && active.is_empty() {
            return;
        }
        let wake = if active.len() < MAX_ACTIVE {
            pending
                .iter()
                .filter_map(|job| {
                    let state = resolvers.get(&job.resolver)?;
                    (state.active < PER_RESOLVER).then_some(state.next_start)
                })
                .min()
        } else {
            None
        };
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => return,
            Some(resolver) = active.next(), if !active.is_empty() => {
                if let Some(state) = resolvers.get_mut(&resolver) { state.active -= 1; }
            },
            job = receiver.recv(), if !closed && pending.len() < QUEUE_SIZE => {
                match job { Some(job) => pending.push_back(job), None => closed = true }
            },
            _ = async { match wake { Some(wake) => tokio::time::sleep_until(wake).await, None => std::future::pending().await } } => {},
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use tokio::sync::Semaphore;

    fn start_test_worker() -> (
        mpsc::Sender<Job>,
        CancellationToken,
        tokio::task::JoinHandle<()>,
    ) {
        let (sender, receiver) = mpsc::channel(QUEUE_SIZE);
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(run(receiver, shutdown.clone()));
        (sender, shutdown, task)
    }

    #[tokio::test]
    async fn queue_time_is_excluded_and_timeout_is_returned_through_reply() {
        let (sender, shutdown, task) = start_test_worker();
        let resolver = "127.0.0.1:53".parse().unwrap();
        let result = submit(
            &sender,
            resolver,
            async { Ok(1) },
            Duration::from_millis(20),
        )
        .await;
        assert_eq!(result, Ok(1));
        let queued = Instant::now();
        let result = submit(
            &sender,
            resolver,
            async { Ok(2) },
            Duration::from_millis(20),
        )
        .await;
        assert_eq!(result, Ok(2));
        assert!(queued.elapsed() >= START_INTERVAL - Duration::from_millis(10));
        let result = submit::<()>(
            &sender,
            resolver,
            std::future::pending(),
            Duration::from_millis(20),
        )
        .await;
        assert_eq!(result, Err(Error::Timeout));
        let result = submit::<()>(
            &sender,
            resolver,
            async { Err(Error::Transport("test failure".into())) },
            TIMEOUT,
        )
        .await;
        assert_eq!(result, Err(Error::Transport("test failure".into())));
        shutdown.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn resolver_limits_preserve_concurrency_and_do_not_block_other_resolvers() {
        let (sender, shutdown, task) = start_test_worker();
        let a = "127.0.0.1:53".parse::<SocketAddr>().unwrap();
        let b = "127.0.0.2:53".parse::<SocketAddr>().unwrap();
        let gate = Arc::new(Semaphore::new(0));
        let (started, mut starts) = mpsc::channel(8);
        let mut jobs = Vec::new();
        for resolver in [a, a, a, a, a, a, b] {
            let sender = sender.clone();
            let gate = gate.clone();
            let started = started.clone();
            jobs.push(tokio::spawn(async move {
                submit(
                    &sender,
                    resolver,
                    async move {
                        started.send((resolver, Instant::now())).await.unwrap();
                        let _permit = gate.acquire().await.unwrap();
                        Ok(())
                    },
                    TIMEOUT,
                )
                .await
            }));
        }
        let mut a_starts = Vec::new();
        let mut b_seen = false;
        for _ in 0..5 {
            let (resolver, time) = tokio::time::timeout(Duration::from_secs(2), starts.recv())
                .await
                .unwrap()
                .unwrap();
            if resolver == a {
                a_starts.push(time);
            } else {
                b_seen = true;
            }
        }
        assert!(
            b_seen,
            "a saturated resolver must not block another resolver"
        );
        assert_eq!(a_starts.len(), PER_RESOLVER);
        for times in a_starts.windows(2) {
            assert!(
                times[1].duration_since(times[0]) >= START_INTERVAL - Duration::from_millis(10)
            );
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(150), starts.recv())
                .await
                .is_err(),
            "a fifth query must wait for an in-flight query to complete"
        );
        gate.add_permits(8);
        for job in jobs {
            assert_eq!(job.await.unwrap(), Ok(()));
        }
        shutdown.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn cancelled_queue_entries_are_skipped_and_shutdown_releases_replies() {
        let (sender, shutdown, task) = start_test_worker();
        let resolver = "127.0.0.1:53".parse().unwrap();
        let polled = Arc::new(AtomicBool::new(false));
        let flag = polled.clone();
        let cancel = CancellationToken::new();
        cancel.cancel();
        sender
            .send(Job {
                resolver,
                cancel,
                work: async move {
                    flag.store(true, Ordering::SeqCst);
                }
                .boxed(),
            })
            .await
            .unwrap();
        let (started, running) = oneshot::channel();
        let request = tokio::spawn(async move {
            submit::<()>(
                &sender,
                resolver,
                async move {
                    let _ = started.send(());
                    std::future::pending().await
                },
                TIMEOUT,
            )
            .await
        });
        running.await.unwrap();
        assert!(!polled.load(Ordering::SeqCst));
        shutdown.cancel();
        assert_eq!(request.await.unwrap(), Err(Error::Unavailable));
        task.await.unwrap();
    }

    #[tokio::test]
    async fn dropping_the_helper_future_cancels_the_in_flight_exchange() {
        struct Dropped(Option<oneshot::Sender<()>>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                if let Some(reply) = self.0.take() {
                    let _ = reply.send(());
                }
            }
        }
        let (sender, shutdown, task) = start_test_worker();
        let (started, running) = oneshot::channel();
        let (dropped, drop_received) = oneshot::channel();
        let request = tokio::spawn(async move {
            submit::<()>(
                &sender,
                "127.0.0.1:53".parse().unwrap(),
                async move {
                    let _guard = Dropped(Some(dropped));
                    let _ = started.send(());
                    std::future::pending().await
                },
                TIMEOUT,
            )
            .await
        });
        running.await.unwrap();
        request.abort();
        tokio::time::timeout(Duration::from_secs(1), drop_received)
            .await
            .unwrap()
            .unwrap();
        shutdown.cancel();
        task.await.unwrap();
    }
}
