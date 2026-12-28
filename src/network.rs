//! Network traffic of the PC (`NetworkSampler`).
//!
//! Windows asks the driver of each adapter for its counters. While the CPU is fully loaded, an
//! answer can take seconds, so that they are read on a thread of their own. Asking all
//! interfaces costs more than all other readings together: a PC has dozens of them, most of
//! them layers of the same few adapters. Only the ones that count are read every time.

use crate::sampler::{mono_now, MIN_ELAPSED_SEC};
use crate::winapi::{self, NetCounters};
use std::collections::HashMap;
use std::sync::mpsc::{channel, sync_channel, Receiver, Sender, SyncSender};
use std::time::{Duration, Instant};

/// The interfaces that count: network adapters. The traffic of a VPN or virtual machine passes
/// through one as well. Without any adapter, everything counts.
pub fn adapters(mut interfaces: Vec<NetCounters>) -> Vec<NetCounters> {
    if interfaces.iter().any(|i| i.hardware) {
        interfaces.retain(|i| i.hardware);
    }
    interfaces
}

/// Bytes sent and received between two readings. An interface that was not there before, or
/// whose counters started again, has no known traffic yet.
pub fn traffic_between(before: &[NetCounters], now: &[NetCounters]) -> (u64, u64) {
    let before: HashMap<u64, &NetCounters> = before.iter().map(|i| (i.luid, i)).collect();
    now.iter()
        .filter_map(|i| {
            let b = before.get(&i.luid)?;
            Some((
                i.sent.checked_sub(b.sent)?,
                i.received.checked_sub(b.received)?,
            ))
        })
        .fold((0, 0), |sum, i| (sum.0 + i.0, sum.1 + i.1))
}

/// Remembers which interfaces count.
#[derive(Default)]
struct Adapters {
    luids: Vec<u64>,
    listed_at: Option<f64>,
}

impl Adapters {
    /// A new adapter is noticed after this time.
    const LIST_EVERY_SEC: f64 = 10.0;

    fn read(&mut self) -> Option<Vec<NetCounters>> {
        let now = mono_now();
        if self
            .listed_at
            .is_some_and(|at| now - at < Self::LIST_EVERY_SEC)
        {
            let known = self.luids.iter().map(|&l| winapi::interface_counters(l));
            // `None` if one of them was removed.
            if let Some(counters) = known.collect::<Option<Vec<_>>>() {
                return Some(counters);
            }
        }
        let counters = adapters(winapi::network_counters()?);
        self.luids = counters.iter().map(|i| i.luid).collect();
        self.listed_at = Some(now);
        Some(counters)
    }
}

struct Reading {
    from: f64,
    to: f64,
    counters: Vec<NetCounters>,
}

/// Bytes per second sent and received between two readings. `None` if they are too close
/// together. Where in a slow reading the counters are from is unknown. The longest possible
/// time counts, so that the result is never higher than the real rate.
fn rates(before: &Reading, now: &Reading) -> Option<(f64, f64)> {
    let sec = now.to - before.from;
    if sec < MIN_ELAPSED_SEC {
        return None;
    }
    let (sent, received) = traffic_between(&before.counters, &now.counters);
    Some((sent as f64 / sec, received as f64 / sec))
}

pub struct NetworkSampler {
    questions: SyncSender<()>,
    answers: Receiver<Option<Reading>>,
    /// Questions without an answer: the one the thread is working on, and one more.
    pending: u32,
    last: Option<Reading>,
}

impl Default for NetworkSampler {
    fn default() -> Self {
        let mut adapters = Adapters::default();
        Self::new(move || adapters.read())
    }
}

impl NetworkSampler {
    const UNKNOWN: (f64, f64) = (f64::NAN, f64::NAN);
    /// How long the other readings wait for this one. It normally takes less than 5 ms.
    const WAIT: Duration = Duration::from_millis(50);

    fn new(read: impl FnMut() -> Option<Vec<NetCounters>> + Send + 'static) -> Self {
        let (questions, asked) = sync_channel(1);
        let (answer, answers) = channel();
        // Without a thread there are no answers. It ends when this value is dropped.
        let _ = std::thread::Builder::new()
            .name("network".to_string())
            .spawn(move || {
                let _ = winapi::set_sampler_priority();
                answer_all(&asked, &answer, read);
            });
        Self {
            questions,
            answers,
            pending: 0,
            last: None,
        }
    }

    /// Measure from now on.
    pub fn prime(&mut self) {
        self.last = self.read();
    }

    /// Bytes per second sent and received since the last known reading. NaN if the drivers do
    /// not answer in time. The next rates then cover that time too.
    pub fn sample(&mut self) -> (f64, f64) {
        let Some(now) = self.read() else {
            return Self::UNKNOWN;
        };
        let rates = match self.last {
            Some(ref before) => match rates(before, &now) {
                Some(rates) => rates,
                None => return Self::UNKNOWN,
            },
            None => Self::UNKNOWN,
        };
        self.last = Some(now);
        rates
    }

    /// Ask for a reading and wait a moment for it. Otherwise the answer to an earlier question,
    /// if there is one.
    fn read(&mut self) -> Option<Reading> {
        if self.questions.try_send(()).is_ok() {
            self.pending += 1;
        }
        let asked = Instant::now();
        let mut latest = None;
        while self.pending > 0 {
            let left = Self::WAIT.saturating_sub(asked.elapsed());
            let Ok(answer) = self.answers.recv_timeout(left) else {
                break;
            };
            self.pending -= 1;
            latest = answer.or(latest);
        }
        latest
    }
}

fn answer_all(
    questions: &Receiver<()>,
    answers: &Sender<Option<Reading>>,
    mut read: impl FnMut() -> Option<Vec<NetCounters>>,
) {
    for () in questions {
        let from = mono_now();
        let reading = read().map(|counters| Reading {
            from,
            to: mono_now(),
            counters,
        });
        if answers.send(reading).is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter(luid: u64, sent: u64) -> NetCounters {
        NetCounters {
            luid,
            hardware: true,
            sent,
            received: 10 * sent,
        }
    }

    #[test]
    fn a_driver_that_does_not_answer_holds_nothing_up() {
        let (release, blocked) = channel::<()>();
        let started = mono_now();
        let mut calls = 0;
        let mut network = NetworkSampler::new(move || {
            calls += 1;
            // 1 MB/s, counted when the driver is asked.
            let sent = ((mono_now() - started) * 1e6) as u64;
            if calls == 2 {
                let _ = blocked.recv();
            }
            Some(vec![adapter(1, sent)])
        });
        while network.last.is_none() {
            network.prime();
        }
        std::thread::sleep(Duration::from_millis(300));
        // These return although the second reading is not over.
        for _ in 0..3 {
            assert!(network.sample().0.is_nan());
        }
        assert_eq!(network.pending, 2);

        release.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let mut rates = network.sample();
        for _ in 0..100 {
            if rates.0.is_finite() {
                break;
            }
            rates = network.sample();
        }
        assert!(rates.0 > 0.0 && rates.0 <= 1.01e6, "{rates:?}");
        assert!((rates.1 / rates.0 - 10.0).abs() < 1e-3, "{rates:?}");
    }

    #[test]
    fn slow_readings_do_not_raise_the_rate() {
        let reading = |from: f64, to: f64, sent: u64| Reading {
            from,
            to,
            counters: vec![adapter(1, sent)],
        };
        // The first one took 1.5 s, and the counters may be from its beginning.
        let slow = reading(10.0, 11.5, 0);
        let (sent, _) = rates(&slow, &reading(11.6, 11.6, 1_600_000)).unwrap();
        assert!((sent - 1e6).abs() < 1.0, "{sent}");
        assert!(rates(&reading(11.6, 11.6, 0), &reading(11.7, 11.7, 9)).is_none());
    }

    #[test]
    fn adapters_are_listed_once_and_then_read_directly() {
        let mut adapters = Adapters::default();
        let Some(first) = adapters.read() else {
            return;
        };
        let listed_at = adapters.listed_at;
        let second = adapters.read().unwrap();
        assert_eq!(adapters.listed_at, listed_at);
        let luids = |r: &[NetCounters]| r.iter().map(|i| i.luid).collect::<Vec<_>>();
        assert_eq!(luids(&first), luids(&second));
        for (a, b) in first.iter().zip(&second) {
            assert_eq!(a.hardware, b.hardware);
            assert!(b.sent >= a.sent && b.received >= a.received, "{a:?} {b:?}");
        }

        // One was removed: list them again.
        adapters.luids.push(u64::MAX);
        assert_eq!(luids(&adapters.read().unwrap()), luids(&first));
        assert!(!adapters.luids.contains(&u64::MAX));
    }
}
