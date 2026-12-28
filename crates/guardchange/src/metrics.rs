//! Process metrics in the Prometheus text format (ADR-017). Process counters; the only labels are the HTTP status code and the build version:
//! nothing that names a secret, an identity or a token can reach a scrape.

use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const BUCKETS: [f64; 12] = [0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0];

static RESPONSES: [AtomicU64; 500] = [const { AtomicU64::new(0) }; 500]; // index: status code - 100
static LATENCY: [AtomicU64; BUCKETS.len()] = [const { AtomicU64::new(0) }; BUCKETS.len()]; // per bucket, not cumulative
static LATENCY_COUNT: AtomicU64 = AtomicU64::new(0);
static LATENCY_SUM_US: AtomicU64 = AtomicU64::new(0);
static STARTED: AtomicU64 = AtomicU64::new(0);
static WITNESS_FAILURES: AtomicU64 = AtomicU64::new(0);

pub fn started() {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    STARTED.store(now.as_secs(), Relaxed);
}

pub fn witness_failed() {
    WITNESS_FAILURES.fetch_add(1, Relaxed);
}

pub fn record(status: u16, took: Duration) {
    if let Some(c) = RESPONSES.get(usize::from(status).wrapping_sub(100)) {
        c.fetch_add(1, Relaxed);
    }
    let s = took.as_secs_f64();
    if let Some(i) = BUCKETS.iter().position(|b| s <= *b) {
        LATENCY[i].fetch_add(1, Relaxed);
    }
    LATENCY_COUNT.fetch_add(1, Relaxed);
    LATENCY_SUM_US.fetch_add(u64::try_from(took.as_micros()).unwrap_or(u64::MAX), Relaxed);
}

pub fn render() -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "# HELP guardchange_build_info The running version.\n# TYPE guardchange_build_info gauge"
    );
    let _ = writeln!(
        o,
        "guardchange_build_info{{version=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(o, "# HELP guardchange_start_time_seconds Server start, Unix time.");
    let _ = writeln!(o, "# TYPE guardchange_start_time_seconds gauge");
    let _ = writeln!(o, "guardchange_start_time_seconds {}", STARTED.load(Relaxed));
    let _ = writeln!(
        o,
        "# HELP guardchange_witness_failures_total Audit witness writes that failed (ADR-022).\n\
         # TYPE guardchange_witness_failures_total counter\nguardchange_witness_failures_total {}",
        WITNESS_FAILURES.load(Relaxed)
    );
    let _ = writeln!(
        o,
        "# HELP guardchange_http_responses_total HTTP responses by status code."
    );
    let _ = writeln!(o, "# TYPE guardchange_http_responses_total counter");
    for (i, c) in RESPONSES.iter().enumerate() {
        let n = c.load(Relaxed);
        if n > 0 {
            let _ = writeln!(o, "guardchange_http_responses_total{{code=\"{}\"}} {n}", i + 100);
        }
    }
    let _ = writeln!(
        o,
        "# HELP guardchange_http_request_duration_seconds Time to answer a request."
    );
    let _ = writeln!(o, "# TYPE guardchange_http_request_duration_seconds histogram");
    let count = LATENCY_COUNT.load(Relaxed);
    let mut cumulative = 0;
    for (b, c) in BUCKETS.iter().zip(&LATENCY) {
        cumulative += c.load(Relaxed);
        let _ = writeln!(
            o,
            "guardchange_http_request_duration_seconds_bucket{{le=\"{b}\"}} {cumulative}"
        );
    }
    // Relaxed loads can race a concurrent record; +Inf must not be below the last bucket.
    let _ = writeln!(
        o,
        "guardchange_http_request_duration_seconds_bucket{{le=\"+Inf\"}} {}",
        count.max(cumulative)
    );
    let sum = LATENCY_SUM_US.load(Relaxed) as f64 / 1e6;
    let _ = writeln!(o, "guardchange_http_request_duration_seconds_sum {sum}");
    let _ = writeln!(
        o,
        "guardchange_http_request_duration_seconds_count {}",
        count.max(cumulative)
    );
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responses_and_latency_are_counted_in_the_text_format() {
        record(204, Duration::from_micros(500));
        record(204, Duration::from_millis(30));
        record(401, Duration::from_secs(9)); // above every bucket: only in +Inf
        record(42, Duration::ZERO); // not a status code: not counted by code, never panics
        let t = render();
        assert!(t.contains("guardchange_http_responses_total{code=\"204\"} 2"), "{t}");
        assert!(t.contains("guardchange_http_responses_total{code=\"401\"} 1"));
        assert!(!t.contains("code=\"42\""));
        assert!(
            t.contains("guardchange_http_request_duration_seconds_bucket{le=\"0.001\"} 2"),
            "{t}"
        );
        assert!(t.contains("guardchange_http_request_duration_seconds_bucket{le=\"0.05\"} 3"));
        assert!(t.contains("guardchange_http_request_duration_seconds_bucket{le=\"5\"} 3"));
        assert!(t.contains("guardchange_http_request_duration_seconds_bucket{le=\"+Inf\"} 4"));
        assert!(t.contains("guardchange_http_request_duration_seconds_count 4"));
    }
}
