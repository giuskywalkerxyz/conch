//! Single-line progress spinner with an elapsed timer for long-running CLI actions.
//!
//! Drawn on **stderr** so it never mixes with machine output on stdout. Nothing is drawn when
//! stderr is not a terminal (pipes, scripts, CI logs). The line is cleared when the action
//! finishes, leaving the normal output untouched.
//!
//! ```text
//! ⠹ conch root s1 · trying sudo fail2ban-client (NOPASSWD) · 0.4s (total 1.9s)
//! ```

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const FRAMES_ASCII: [&str; 4] = ["|", "/", "-", "\\"];
const TEAL: &str = "\x1b[38;2;143;245;223m"; // #8ff5df
const GREEN: &str = "\x1b[38;2;61;220;132m"; // #3ddc84
const MUTED: &str = "\x1b[38;2;122;146;139m";
const RESET: &str = "\x1b[0m";

const TICK: Duration = Duration::from_millis(100);

struct State {
    label: String,
    total_start: Instant,
    step_start: Instant,
}

/// Cheap cloneable handle used to update the spinner's current step label from callbacks.
#[derive(Clone)]
pub struct StepHandle {
    state: Arc<Mutex<State>>,
}

impl StepHandle {
    /// Change the current step label (the per-step timer restarts).
    pub fn step(&self, label: &str) {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.label = label.to_string();
        guard.step_start = Instant::now();
    }
}

/// A spinner + timer drawn on stderr while an action runs.
pub struct Spinner {
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    prefix: String,
}

impl Spinner {
    /// Start a spinner on stderr with the given `prefix` (e.g. `conch root s1`) and initial
    /// `label`. Returns `None` when stderr is not a terminal (nothing is drawn).
    pub fn start(prefix: &str, label: &str) -> Option<Spinner> {
        Self::start_on(prefix, label, std::io::stderr().is_terminal())
    }

    /// Like [`Spinner::start`] with an explicit terminal flag (for tests).
    pub fn start_on(prefix: &str, label: &str, is_tty: bool) -> Option<Spinner> {
        if !is_tty {
            return None;
        }
        let color = crate::banner::pwned_color_enabled(true);
        let now = Instant::now();
        let state = Arc::new(Mutex::new(State {
            label: label.to_string(),
            total_start: now,
            step_start: now,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_state = state.clone();
        let thread_stop = stop.clone();
        let prefix_owned = prefix.to_string();
        let handle = std::thread::spawn(move || {
            let mut tick: usize = 0;
            loop {
                {
                    let guard = thread_state.lock().unwrap_or_else(|p| p.into_inner());
                    let total = guard.total_start.elapsed().as_secs_f64();
                    let step = guard.step_start.elapsed().as_secs_f64();
                    let mut err = std::io::stderr().lock();
                    let _ = write!(err, "\r\x1b[2K");
                    if color {
                        let frame = FRAMES[tick % FRAMES.len()];
                        let _ = write!(
                            err,
                            "{TEAL}{frame}{RESET} {GREEN}{prefix_owned}{RESET} {MUTED}·{RESET} {} {MUTED}·{RESET} {step:.1}s {MUTED}(total {total:.1}s){RESET}",
                            guard.label
                        );
                    } else {
                        let frame = FRAMES_ASCII[tick % FRAMES_ASCII.len()];
                        let _ = write!(
                            err,
                            "{frame} {prefix_owned} - {} - {step:.1}s (total {total:.1}s)",
                            guard.label
                        );
                    }
                    let _ = err.flush();
                }
                // Sleep in small slices so stopping is responsive.
                for _ in 0..(TICK.as_millis() / 10) as usize {
                    if thread_stop.load(Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                tick = tick.wrapping_add(1);
            }
        });
        Some(Spinner {
            state,
            stop,
            handle: Some(handle),
            prefix: prefix.to_string(),
        })
    }

    /// Handle for updating the step label from callbacks (clonable, `'static`).
    pub fn stepper(&self) -> StepHandle {
        StepHandle {
            state: self.state.clone(),
        }
    }

    /// Update the current step label directly.
    pub fn step(&self, label: &str) {
        self.stepper().step(label);
    }

    /// The prefix the spinner was started with.
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Stop the spinner, clear its line and optionally leave a final one-line summary on stderr.
    pub fn finish(mut self, summary: Option<&str>) {
        self.stop_and_clear(summary);
    }

    fn stop_and_clear(&mut self, summary: Option<&str>) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        let mut err = std::io::stderr().lock();
        let _ = write!(err, "\r\x1b[2K");
        if let Some(line) = summary {
            let _ = writeln!(err, "{line}");
        }
        let _ = err.flush();
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        if self.handle.is_some() {
            self.stop_and_clear(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_spinner_without_a_terminal() {
        assert!(Spinner::start_on("conch root s1", "starting", false).is_none());
    }

    #[test]
    fn stepper_updates_the_label_and_spinner_stops_cleanly() {
        let sp = Spinner::start_on("conch root s1", "starting", true).expect("tty spinner");
        assert_eq!(sp.prefix(), "conch root s1");
        let h = sp.stepper();
        h.step("trying sudo id (generic)");
        std::thread::sleep(Duration::from_millis(30));
        {
            let guard = sp.state.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(guard.label, "trying sudo id (generic)");
            assert!(guard.step_start >= guard.total_start);
        }
        sp.finish(None);
    }
}
