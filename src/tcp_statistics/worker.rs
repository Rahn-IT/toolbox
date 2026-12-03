use std::{
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

use super::{Error, Key, Sample};

#[derive(Clone, Debug)]
pub enum Event {
    Sample(Sample),
    Gap(Instant),
    Stopped(Error),
}

/// Cancellation invalidates the consumer immediately. A native call already in flight
/// finishes on its worker, which retains its permit and restores OS state before exiting.
pub fn watch(
    key: Key,
    cancel: CancellationToken,
) -> impl futures_util::Stream<Item = Event> + Send + 'static {
    let (sender, receiver) = mpsc::channel(16);
    let guard = cancel.clone().drop_guard();
    tokio::spawn(async move {
        static WORKERS: OnceLock<Arc<Semaphore>> = OnceLock::new();
        let semaphore = WORKERS.get_or_init(|| Arc::new(Semaphore::new(4))).clone();
        let permit = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            permit = semaphore.acquire_owned() => match permit { Ok(permit) => permit, Err(_) => return },
        };
        let terminal_sender = sender.clone();
        let worker_cancel = cancel.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            collect(key, worker_cancel, sender)
        })
        .await;
        let error = match result {
            Ok(error) => error,
            Err(error) => Some(Error::System(error.to_string())),
        };
        if let Some(error) = error {
            tokio::select! {
                _ = cancel.cancelled() => {},
                _ = terminal_sender.send(Event::Stopped(error)) => {},
            }
        }
    });
    futures_util::stream::unfold((receiver, guard), |(mut receiver, guard)| async move {
        receiver
            .recv()
            .await
            .map(|event| (event, (receiver, guard)))
    })
}

#[cfg(any(windows, target_os = "linux"))]
fn collect(key: Key, cancel: CancellationToken, sender: mpsc::Sender<Event>) -> Option<Error> {
    if cancel.is_cancelled() {
        return None;
    }
    let mut session = match super::platform::Session::open(&key) {
        Ok(session) => session,
        Err(error) => return Some(error),
    };
    let mut discontinuous = false;
    while !cancel.is_cancelled() && !sender.is_closed() {
        let event = match session.sample() {
            Ok(mut sample) => {
                sample.discontinuous |= discontinuous;
                Event::Sample(sample)
            }
            Err(Error::Timeout) => Event::Gap(Instant::now()),
            Err(error) => return Some(error),
        };
        if cancel.is_cancelled() {
            break;
        }
        discontinuous = sender.try_send(event).is_err();
        let next = Instant::now() + Duration::from_secs(1);
        while !cancel.is_cancelled() && !sender.is_closed() && Instant::now() < next {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;

    #[tokio::test]
    async fn cancelled_session_never_attaches_and_closes_stream() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let stream = watch(
            Key {
                local: "127.0.0.1:1".parse().unwrap(),
                remote: "127.0.0.1:2".parse().unwrap(),
                identity: super::super::Identity::Windows { created: 0, pid: 0 },
            },
            cancel,
        );
        futures_util::pin_mut!(stream);
        assert!(
            tokio::time::timeout(Duration::from_secs(2), stream.next())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn dropping_stream_cancels_native_worker_request() {
        let cancel = CancellationToken::new();
        let stream = watch(
            Key {
                local: "127.0.0.1:1".parse().unwrap(),
                remote: "127.0.0.1:2".parse().unwrap(),
                identity: super::super::Identity::Windows { created: 0, pid: 0 },
            },
            cancel.clone(),
        );
        drop(stream);
        assert!(cancel.is_cancelled());
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
fn collect(_key: Key, _cancel: CancellationToken, sender: mpsc::Sender<Event>) -> Option<Error> {
    Some(Error::Unsupported(
        "Connection statistics are unavailable on this platform".into(),
    ))
}
