//! How much the connection can carry, learned from the frames themselves.
//!
//! The viewer acknowledges every frame once it has decoded it. A frame that
//! comes back later than frames usually do was waiting in a queue somewhere:
//! we are sending more than the link carries, so we send less. Frames that
//! keep coming back promptly while we are actually using the rate: there is
//! room, so we try a little more.

use std::time::{Duration, Instant};

pub struct Link {
    rate: f64,
    low: f64,
    top: f64,
    /// the quickest a frame came back lately (seconds): the link with nothing queued
    base: f64,
    base_at: Instant,
    /// how much later than that frames come back now (smoothed)
    late: f64,
    changed: Instant,
    /// bits sent lately (fades with a time constant of a second)
    used: f64,
    used_at: Instant,
}

impl Link {
    pub fn new(start: u32, low: u32, top: u32, now: Instant) -> Link {
        Link { rate: start as f64, low: low as f64, top: top as f64, base: f64::MAX, base_at: now, late: 0.0, changed: now, used: 0.0, used_at: now }
    }

    /// Bits per second to aim for.
    pub fn rate(&self) -> u32 {
        self.rate as u32
    }

    /// A different picture size has different limits.
    pub fn limits(&mut self, low: u32, top: u32) {
        (self.low, self.top) = (low as f64, top as f64);
        self.rate = self.rate.clamp(self.low, self.top);
    }

    /// How many frames may be on their way at once, for a network round trip of `rtt`.
    /// A far-away viewer needs a few in the pipe to get a smooth picture; a near one
    /// gets the freshest picture with two.
    pub fn window(rtt: Duration) -> usize {
        (2 + (rtt.as_millis() / 45) as usize).min(6)
    }

    fn fade(&mut self, now: Instant) {
        let dt = now.saturating_duration_since(self.used_at).as_secs_f64();
        self.used *= (-dt).exp();
        self.used_at = now;
    }

    pub fn sent(&mut self, bytes: usize, now: Instant) {
        self.fade(now);
        self.used += bytes as f64 * 8.0;
    }

    /// A frame came back `took` after it was sent.
    pub fn acked(&mut self, took: Duration, now: Instant) {
        let t = took.as_secs_f64();
        // the quickest of the last while (routes change: forget an old best after 15 s)
        if t < self.base || now.saturating_duration_since(self.base_at) > Duration::from_secs(15) {
            self.base = t;
            self.base_at = now;
        }
        self.late = 0.7 * self.late + 0.3 * (t - self.base).max(0.0);
        if now.saturating_duration_since(self.changed) < Duration::from_millis(400) {
            return;
        }
        self.fade(now);
        if self.late > 0.14 {
            // queueing: back off at once, and by more when it is bad
            self.rate *= if self.late > 0.4 { 0.6 } else { 0.8 };
            self.late *= 0.5;
            self.changed = now;
        } else if self.late < 0.045 && self.used > self.rate * 0.35 {
            // prompt, and we are really using it: probe upwards
            self.rate *= 1.12;
            self.changed = now;
        }
        self.rate = self.rate.clamp(self.low, self.top);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A link that carries `cap` bits a second: play a minute of sending at whatever `Link` says.
    fn play(cap: f64, rtt: f64, start: u32) -> u32 {
        let t0 = Instant::now();
        let mut l = Link::new(start, 300_000, 30_000_000, t0);
        let mut queue = 0.0f64; // seconds of data waiting
        for i in 0..(60 * 30) {
            let now = t0 + Duration::from_millis(i * 33);
            // a busy screen: every tick uses the whole rate
            let bits = l.rate() as f64 / 30.0;
            queue = (queue - 1.0 / 30.0).max(0.0) + bits / cap;
            l.sent((bits / 8.0) as usize, now);
            l.acked(Duration::from_secs_f64(rtt + queue), now);
        }
        l.rate()
    }

    #[test]
    fn finds_what_the_link_carries() {
        // a thin link: comes down from a start that is far too high, and stays near the capacity
        let r = play(1_000_000.0, 0.03, 4_000_000);
        assert!((500_000..=1_300_000).contains(&r), "1 Mbit link -> {r}");
        // a wide link: climbs
        let r = play(50_000_000.0, 0.01, 2_000_000);
        assert!(r > 15_000_000, "50 Mbit link -> {r}");
        // far away (a relay): the rate is still found
        let r = play(3_000_000.0, 0.18, 4_000_000);
        assert!((1_500_000..=3_900_000).contains(&r), "3 Mbit link at 180 ms -> {r}");
        // near: two frames on their way; far: a few more, never many
        assert_eq!((Link::window(Duration::from_millis(8)), Link::window(Duration::from_millis(100)), Link::window(Duration::from_millis(900))), (2, 4, 6));
    }

    #[test]
    fn an_idle_screen_does_not_inflate_the_rate() {
        let t0 = Instant::now();
        let mut l = Link::new(2_000_000, 300_000, 30_000_000, t0);
        for i in 0..600 {
            let now = t0 + Duration::from_millis(i * 100);
            l.sent(200, now); // a blinking cursor
            l.acked(Duration::from_millis(20), now);
        }
        assert_eq!(l.rate(), 2_000_000);
    }
}
