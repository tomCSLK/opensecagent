//! The service: reports the inventory on its own, at the interval opensecmon asks for.
//!
//! Each round reads the agent's files again, so an enrollment made while the service runs (from the enrollment
//! dialog) is picked up within a minute, and a revoked computer stays quiet until it is enrolled again.

use std::hash::{BuildHasher, Hasher};
use std::time::Duration;

use tokio::task::JoinHandle;

use crate::agent::{self, Agent, Error};
use crate::api::ApiError;
use crate::inventory::{self, Inventory, InventoryError};
use crate::log;

/// How often the files are looked at while the computer is not enrolled or was revoked (no network).
const IDLE_S: u64 = 60;
/// Wait after the start before an overdue report, so the network and the session are up after a boot.
const START_DELAY_S: u64 = 60;
/// Waits after failed rounds in a row: 5, 15, then 60 min.
const BACKOFF_S: [u64; 3] = [300, 900, 3600];
/// Reading the inventory takes seconds. After this long the round is given up (a file system that does not answer).
const INVENTORY_MAX: Duration = Duration::from_secs(300);
/// The interval if opensecmon has not named one yet (its value for opensecagent).
const DEFAULT_INTERVAL_S: u64 = 900;
/// Bounds for the intervals and waits opensecmon names.
const INTERVAL_MIN_S: u64 = 60;
const INTERVAL_MAX_S: u64 = 24 * 3600;

/// What a round of the service came to.
#[derive(Debug)]
enum Round {
    /// Not enrolled, or revoked: look again later.
    Idle,
    /// The next report is not due yet.
    NotDue(u64),
    /// Reported; the next report in this many seconds.
    Reported(u64),
    /// opensecmon asked to wait this long.
    Wait(u64),
    /// Something failed; the backoff applies.
    Failed,
}

/// Runs until `stop` finishes (the service manager asks the service to stop), also in the middle of a round. The
/// thread that reads the inventory may still be at work then: end the runtime with `shutdown_background`.
pub async fn run(agent: Agent, stop: impl Future<Output = ()>) -> Result<(), Error> {
    log::line(format_args!(
        "opensecagent {} started",
        crate::api::AGENT_VERSION
    ));
    let mut reader = Reader::new(inventory::collect);
    let mut idle = Idle::default();
    let mut failures = 0usize;
    let mut first = true;
    tokio::pin!(stop);
    loop {
        let round = if first {
            first = false;
            match (idle.reason(&agent), due_in(&agent)) {
                (true, _) => Round::Idle,
                (false, Some(s @ 1..)) => Round::NotDue(s),
                (false, _) => Round::NotDue(START_DELAY_S),
            }
        } else {
            tokio::select! {
                round = round(&agent, &mut reader, &mut idle) => round,
                () = &mut stop => return stopped(),
            }
        };
        failures = if matches!(round, Round::Failed) {
            failures + 1
        } else {
            0
        };
        let wait = wait_after(&round, failures, random());
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(wait)) => {}
            () = &mut stop => return stopped(),
        }
    }
}

fn stopped() -> Result<(), Error> {
    log::line(format_args!("opensecagent stopped"));
    Ok(())
}

/// Why nothing is reported, written to the log once and not with every look at the files.
#[derive(Default)]
struct Idle {
    logged: Option<String>,
}

impl Idle {
    /// Whether there is nothing to do: not enrolled, revoked, or files that cannot be read.
    fn reason(&mut self, agent: &Agent) -> bool {
        let reason = match agent.ready() {
            Err(Error::NotEnrolled) => None,
            Err(e) => Some(e.to_string()),
            Ok(()) if agent.state().revoked => Some(Error::Revoked.to_string()),
            Ok(()) => {
                self.logged = None;
                return false;
            }
        };
        if let Some(reason) = &reason
            && self.logged.as_ref() != Some(reason)
        {
            log::line(format_args!("nothing is reported: {reason}"));
        }
        self.logged = reason;
        true
    }
}

/// Reads the inventory in a thread of its own, so that the service can stop meanwhile.
struct Reader {
    collect: fn() -> Result<Inventory, InventoryError>,
    limit: Duration,
    /// A reading given up that has not come back. No other one is started beside it.
    late: Option<JoinHandle<Result<Inventory, InventoryError>>>,
}

impl Reader {
    fn new(collect: fn() -> Result<Inventory, InventoryError>) -> Self {
        Self {
            collect,
            limit: INVENTORY_MAX,
            late: None,
        }
    }

    async fn read(&mut self) -> Result<Inventory, InventoryError> {
        let err = |e: String| Err(InventoryError::Read("the inventory", e));
        // What a late reading found is old by now.
        if self.late.take_if(|t| t.is_finished()).is_none() && self.late.is_some() {
            return err("an earlier reading still hangs".into());
        }
        let mut task = tokio::task::spawn_blocking(self.collect);
        match tokio::time::timeout(self.limit, &mut task).await {
            Ok(Ok(result)) => result,
            Ok(Err(e)) => err(e.to_string()),
            Err(_) => {
                self.late = Some(task);
                err(format!("no end after {} s", self.limit.as_secs()))
            }
        }
    }
}

/// Seconds until the next report is due; `None` if the computer is not enrolled, revoked or never reported.
fn due_in(agent: &Agent) -> Option<u64> {
    let state = agent.state();
    if state.revoked {
        return None;
    }
    let last = state.last_report?;
    let interval = bounded(state.next_report_s.unwrap_or(DEFAULT_INTERVAL_S));
    let now = agent::now();
    // A last report in the future: the clock was set back. Report now, which also writes the right time.
    if last > now {
        return Some(0);
    }
    Some(last.saturating_add(interval).saturating_sub(now))
}

async fn round(agent: &Agent, reader: &mut Reader, idle: &mut Idle) -> Round {
    if idle.reason(agent) {
        return Round::Idle;
    }
    if let Some(s @ 1..) = due_in(agent) {
        return Round::NotDue(s);
    }
    let inventory = match reader.read().await {
        Ok(i) => i,
        Err(e) => {
            let e = Error::Inventory(e);
            log::line(format_args!(
                "the inventory could not be read, the report waits: {e}"
            ));
            agent.note_error(&e);
            return Round::Failed;
        }
    };
    let known = agent.state().unread;
    for u in inventory.unread.iter().filter(|u| !known.contains(&u.why)) {
        log::note(format_args!("note: {}", u.why));
    }
    match agent.report(&inventory, false).await {
        Ok(r) => {
            if r.short {
                log::line(format_args!("inventory unchanged (sent its hash)"));
            } else {
                log::line(format_args!(
                    "inventory sent ({} KB)",
                    r.size.div_ceil(1024)
                ));
            }
            for w in &r.warnings {
                log::line(format_args!(
                    "opensecmon skipped {} entries ({})",
                    w.count, w.code
                ));
            }
            Round::Reported(r.next_report_s)
        }
        Err(Error::NotEnrolled | Error::Revoked) => {
            idle.reason(agent);
            Round::Idle
        }
        Err(Error::Wait(s)) => {
            log::line(format_args!("opensecmon asks to wait {s} s"));
            Round::Wait(s)
        }
        Err(e @ Error::Api(ApiError::Http(_))) => {
            log::line(format_args!("opensecmon could not be reached: {e}"));
            Round::Failed
        }
        Err(e) => {
            log::line(format_args!("the report did not work: {e}"));
            Round::Failed
        }
    }
}

/// The wait after a round, with up to 10 % jitter on the report interval so that many computers do not report
/// at the same moment.
fn wait_after(round: &Round, failures: usize, random: u64) -> u64 {
    match *round {
        Round::Idle => IDLE_S,
        Round::NotDue(s) => s.clamp(1, INTERVAL_MAX_S),
        Round::Reported(s) => {
            let s = bounded(s);
            s + random % (s / 10 + 1)
        }
        Round::Wait(s) => s.clamp(1, INTERVAL_MAX_S),
        Round::Failed => BACKOFF_S[failures.clamp(1, BACKOFF_S.len()) - 1],
    }
}

fn bounded(interval: u64) -> u64 {
    interval.clamp(INTERVAL_MIN_S, INTERVAL_MAX_S)
}

/// A random number for the jitter, from the random keys of the standard library.
fn random() -> u64 {
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(agent::now());
    h.finish()
}

/// Finishes on SIGTERM from systemd, or on Ctrl+C in a terminal (also on Windows, where the service manager has
/// its own way, see `winsvc`).
pub async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{Enrollment, State, Store, Token};

    #[test]
    fn waits_follow_the_round() {
        assert_eq!(wait_after(&Round::Idle, 0, 7), 60);
        assert_eq!(wait_after(&Round::NotDue(0), 0, 7), 1);
        assert_eq!(wait_after(&Round::NotDue(400), 0, 7), 400);
        assert_eq!(wait_after(&Round::Wait(120), 0, 7), 120);
        assert_eq!(wait_after(&Round::Wait(10_000_000), 0, 7), 86_400);
        // The interval plus at most 10 %.
        assert_eq!(wait_after(&Round::Reported(900), 0, 0), 900);
        assert_eq!(wait_after(&Round::Reported(900), 0, 90), 990);
        assert_eq!(wait_after(&Round::Reported(900), 0, 91), 900);
        for r in [1u64, 12_345, u64::MAX] {
            let w = wait_after(&Round::Reported(900), 0, r);
            assert!((900..=990).contains(&w), "{w}");
        }
        // Silly intervals from the server are bounded.
        assert_eq!(wait_after(&Round::Reported(0), 0, 0), 60);
        assert_eq!(wait_after(&Round::Reported(u64::MAX), 0, 0), 86_400);
    }

    #[test]
    fn failures_back_off() {
        let waits: Vec<u64> = (1..=5).map(|n| wait_after(&Round::Failed, n, 0)).collect();
        assert_eq!(waits, [300, 900, 3600, 3600, 3600]);
    }

    #[test]
    fn the_next_report_is_due_after_the_interval() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().to_path_buf());
        let agent = Agent::new(Store::new(dir.path().to_path_buf()));
        assert_eq!(due_in(&agent), None);
        let now = agent::now();
        let mut state = State {
            last_report: Some(now - 100),
            next_report_s: Some(900),
            ..State::default()
        };
        store.save_state(&state).unwrap();
        let due = due_in(&agent).unwrap();
        assert!((799..=800).contains(&due), "{due}");
        state.last_report = Some(now - 5000);
        store.save_state(&state).unwrap();
        assert_eq!(due_in(&agent), Some(0));
        // A clock set back does not stop the reports: the time of the last one lies in the future, whenever the
        // service looks. The next report is due at once.
        for last in [now + 1_000_000, u64::MAX] {
            state.last_report = Some(last);
            store.save_state(&state).unwrap();
            assert_eq!(due_in(&agent), Some(0));
        }
        state.revoked = true;
        store.save_state(&state).unwrap();
        assert_eq!(due_in(&agent), None);
    }

    #[test]
    fn the_reason_for_silence_is_logged_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().to_path_buf());
        let agent = Agent::new(store.clone());
        let mut idle = Idle::default();
        assert!(idle.reason(&agent));
        assert_eq!(idle.logged, None, "not enrolled is no news");
        let enrollment = Enrollment {
            address: "opensecmon.example".into(),
            fingerprint: None,
            device: "laptop".into(),
            enrolled_at: 1,
        };
        store
            .save_enrollment(&enrollment, &Token::new("osm1_x").unwrap())
            .unwrap();
        assert!(!idle.reason(&agent));
        let revoked = State {
            revoked: true,
            ..State::default()
        };
        store.save_state(&revoked).unwrap();
        assert!(idle.reason(&agent), "before the inventory is read");
        assert!(idle.logged.as_ref().unwrap().contains("enroll it again"));
        std::fs::write(dir.path().join("enrollment.json"), "{").unwrap();
        assert!(idle.reason(&agent));
        assert!(idle.logged.unwrap().contains("enrollment.json"));
    }

    fn empty() -> Result<Inventory, InventoryError> {
        Ok(Inventory {
            hostname: String::new(),
            os: inventory::Os::default(),
            dpkg: None,
            items: Vec::new(),
            unread: Vec::new(),
        })
    }

    #[tokio::test]
    async fn a_reading_that_hangs_is_given_up_and_not_started_twice() {
        let mut reader = Reader::new(|| {
            std::thread::sleep(Duration::from_millis(400));
            empty()
        });
        reader.limit = Duration::from_millis(50);
        assert!(reader.read().await.is_err());
        let e = reader.read().await.unwrap_err();
        assert!(e.to_string().contains("still hangs"), "{e}");
        tokio::time::sleep(Duration::from_millis(600)).await;
        reader.collect = empty;
        reader.limit = Duration::from_secs(5);
        reader.read().await.unwrap();
        reader.collect = || panic!("on purpose");
        assert!(reader.read().await.is_err());
        reader.collect = empty;
        reader.read().await.unwrap();
    }
}
