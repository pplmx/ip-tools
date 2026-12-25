use std::io::IsTerminal;
use std::sync::atomic::{AtomicUsize, Ordering};

const fn should_show(total: usize, no_color_flag: bool, no_color_env: bool, stderr_tty: bool) -> bool {
    total > 1 && !no_color_flag && !no_color_env && stderr_tty
}

pub struct Progress {
    shown: bool,
    done: AtomicUsize,
    total: usize,
    max_line: AtomicUsize,
}

impl Progress {
    pub fn new(total: usize, no_color_flag: bool) -> Self {
        let shown = should_show(
            total,
            no_color_flag,
            std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()),
            std::io::stderr().is_terminal(),
        );
        Self {
            shown,
            done: AtomicUsize::new(0),
            total,
            max_line: AtomicUsize::new(0),
        }
    }

    pub fn step(&self, label: &str) {
        if !self.shown {
            return;
        }
        let done = self.done.fetch_add(1, Ordering::Relaxed) + 1;
        let line = format!("  {done}/{} {label}", self.total);
        let chars = line.chars().count();
        let width = self.max_line.fetch_max(chars, Ordering::Relaxed).max(chars);
        let padded = padded_line(&line, width);
        eprint!("\r{padded}");
    }

    pub fn finish(&self) {
        if !self.shown {
            return;
        }
        let done = self.done.load(Ordering::Relaxed);
        let line = completion_line(done, self.total, self.max_line.load(Ordering::Relaxed));
        eprintln!("\r{line}");
    }
}

fn padded_line(line: &str, pad_to: usize) -> String {
    let pad = pad_to.saturating_sub(line.chars().count());
    format!("{line}{}", " ".repeat(pad))
}

fn completion_line(done: usize, total: usize, pad_to: usize) -> String {
    padded_line(&format!("  {done}/{total} complete"), pad_to)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_gate_requires_multi_target_terminal_and_no_quiet_switch() {
        let gate = should_show;
        assert!(gate(2, false, false, true), "watchable multi-target sweep");
        assert!(!gate(1, false, false, true));
        assert!(!gate(0, false, false, true));
        assert!(!gate(2, true, false, true), "--no-color also quiets progress");
        assert!(!gate(2, false, true, true), "NO_COLOR quiets progress");
        assert!(!gate(2, false, false, false), "non-TTY stderr stays clean");
        assert!(!gate(2, true, true, false));
    }

    #[test]
    fn step_lines_pad_to_the_longest_label_seen() {
        assert_eq!(padded_line("  1/2 abc", 12), "  1/2 abc   ");
        assert_eq!(padded_line("  1/2 abcdef", 12), "  1/2 abcdef");
        assert_eq!(completion_line(2, 2, 12), "  2/2 complete");
    }

    #[test]
    fn completion_line_pads_past_a_longer_step_label() {
        let line = completion_line(3, 3, 30);
        assert_eq!(line.len(), 30, "the line must overwrite the full 30-char step");
        assert!(
            line.starts_with("  3/3 complete"),
            "completion text preserved: {line:?}"
        );
        assert_eq!(completion_line(2, 10, 0), "  2/10 complete");
        assert_eq!(completion_line(2, 10, 6), "  2/10 complete");
    }

    #[test]
    fn silent_progress_is_a_noop() {
        let progress = Progress {
            shown: false,
            done: AtomicUsize::new(0),
            total: 3,
            max_line: AtomicUsize::new(0),
        };
        progress.step("a");
        progress.step("b");
        progress.finish();
        assert_eq!(progress.done.load(Ordering::Relaxed), 0);
    }
}
