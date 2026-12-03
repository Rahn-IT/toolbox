use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

use crate::tcp_statistics::Sample;

const MAX_SAMPLES: usize = 600;
const MAX_AGE: Duration = Duration::from_secs(600);

#[derive(Clone, Debug)]
pub(super) struct Frame {
    pub elapsed: f64,
    pub break_before: bool,
    pub rtt_ms: Option<f64>,
    pub retransmissions: Option<f64>,
    pub sent_rate: Option<f64>,
    pub received_rate: Option<f64>,
}

pub(super) struct History {
    started: Instant,
    previous: Option<Sample>,
    pub frames: VecDeque<Frame>,
    pub revision: u64,
}

impl History {
    pub fn new(started: Instant) -> Self {
        Self {
            started,
            previous: None,
            frames: VecDeque::new(),
            revision: 0,
        }
    }

    pub fn push(&mut self, sample: Sample) {
        if sample.at < self.started
            || self.frames.back().is_some_and(|frame| {
                sample.at.duration_since(self.started).as_secs_f64() <= frame.elapsed
            })
            || self
                .previous
                .as_ref()
                .is_some_and(|previous| sample.at <= previous.at)
        {
            self.previous = None;
            return;
        }
        let previous = self
            .previous
            .as_ref()
            .filter(|previous| !sample.discontinuous && !rolled_back(previous, &sample));
        let seconds = previous.map(|previous| sample.at.duration_since(previous.at).as_secs_f64());
        let delta = |current: Option<u64>, prior: Option<u64>| {
            current
                .zip(prior)
                .and_then(|(current, prior)| current.checked_sub(prior))
                .map(|delta| delta as f64)
        };
        let frame = Frame {
            elapsed: sample.at.duration_since(self.started).as_secs_f64(),
            break_before: previous.is_none() && !self.frames.is_empty(),
            rtt_ms: sample.rtt.map(|rtt| rtt.as_secs_f64() * 1000.0),
            retransmissions: previous.and_then(|previous| {
                delta(
                    sample.retransmitted_segments,
                    previous.retransmitted_segments,
                )
            }),
            sent_rate: previous
                .and_then(|previous| delta(sample.sent_acked, previous.sent_acked))
                .zip(seconds)
                .map(|(bytes, seconds)| bytes / seconds),
            received_rate: previous
                .and_then(|previous| delta(sample.received, previous.received))
                .zip(seconds)
                .map(|(bytes, seconds)| bytes / seconds),
        };
        self.previous = Some(sample);
        self.append(frame);
    }

    pub fn gap(&mut self, at: Instant) {
        if at < self.started
            || self
                .frames
                .back()
                .is_some_and(|frame| at.duration_since(self.started).as_secs_f64() <= frame.elapsed)
        {
            return;
        }
        self.previous = None;
        self.append(Frame {
            elapsed: at.duration_since(self.started).as_secs_f64(),
            break_before: true,
            rtt_ms: None,
            retransmissions: None,
            sent_rate: None,
            received_rate: None,
        });
    }

    fn append(&mut self, frame: Frame) {
        let oldest = frame.elapsed - MAX_AGE.as_secs_f64();
        self.frames.push_back(frame);
        while self.frames.len() > MAX_SAMPLES
            || self
                .frames
                .front()
                .is_some_and(|frame| frame.elapsed < oldest)
        {
            self.frames.pop_front();
        }
        self.revision += 1;
    }
}

fn rolled_back(previous: &Sample, current: &Sample) -> bool {
    [
        (
            previous.retransmitted_segments,
            current.retransmitted_segments,
        ),
        (previous.sent_acked, current.sent_acked),
        (previous.received, current.received),
    ]
    .into_iter()
    .any(|(previous, current)| {
        previous
            .zip(current)
            .is_some_and(|(previous, current)| current < previous)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(at: Instant, count: u64) -> Sample {
        Sample {
            at,
            rtt: Some(Duration::from_millis(12)),
            retransmitted_segments: Some(count),
            sent_acked: Some(count * 100),
            received: Some(count * 200),
            discontinuous: false,
        }
    }

    #[test]
    fn rates_use_elapsed_time_and_reset_after_gaps_or_counter_rollback() {
        let start = Instant::now();
        let mut history = History::new(start);
        history.push(sample(start, 5));
        assert_eq!(history.frames[0].sent_rate, None);
        history.push(sample(start + Duration::from_secs(2), 8));
        assert_eq!(history.frames[1].sent_rate, Some(150.0));
        assert_eq!(history.frames[1].retransmissions, Some(3.0));
        history.gap(start + Duration::from_secs(3));
        let revision = history.revision;
        history.push(sample(start + Duration::from_secs(2), 9));
        history.gap(start + Duration::from_secs(2));
        assert_eq!(history.revision, revision);
        history.push(sample(start + Duration::from_secs(4), 10));
        assert_eq!(history.frames[3].sent_rate, None);
        history.push(sample(start + Duration::from_secs(5), 1));
        assert_eq!(history.frames[4].sent_rate, None);
        history.push(sample(start + Duration::from_secs(6), 2));
        assert_eq!(history.frames[5].sent_rate, Some(100.0));
        history.push(sample(start + Duration::from_secs(6), 3));
        history.push(sample(start + Duration::from_secs(7), 4));
        assert_eq!(history.frames.back().unwrap().sent_rate, None);
        assert!(history.frames.back().unwrap().break_before);
    }

    #[test]
    fn history_bounds_count_and_age_and_keeps_unavailable_values_missing() {
        let start = Instant::now();
        let mut history = History::new(start);
        for index in 0..1000 {
            history.push(sample(start + Duration::from_millis(index), index));
        }
        assert_eq!(history.frames.len(), MAX_SAMPLES);
        let mut latest = sample(start + Duration::from_secs(1000), 1001);
        latest.rtt = None;
        latest.received = None;
        latest.discontinuous = true;
        history.push(latest);
        assert_eq!(history.frames.len(), 1);
        assert_eq!(history.frames[0].rtt_ms, None);
        assert_eq!(history.frames[0].received_rate, None);
        let revision = history.revision;
        history.push(sample(start + Duration::from_secs(999), 1002));
        assert_eq!(history.revision, revision);
    }
}
