use std::collections::VecDeque;
use std::iter::FromIterator;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::tree::TreeStats;
use crate::tree::name::printable;
use crate::ui::UI;
use crate::util;

const PRINT_PERIOD: Duration = Duration::from_millis(100);
const SPEED_CALC_PERIOD: Duration = Duration::from_secs(10); // Calculate speed over the last 10 seconds
const KEEP_STAMPS_COUNT: usize =
    (SPEED_CALC_PERIOD.as_millis() / PRINT_PERIOD.as_millis()) as usize;

const PROGRESS_VERBOSITY: i32 = 0;

pub struct ProgressPrinter<'a> {
    ui: &'a dyn UI,
    start_time: Instant,
    stamps: VecDeque<(Instant, u64)>,
    last_printed_period: i64,
    printed_progress_at_least_once: bool,
    filesize: Option<u64>,
    written_bytes: u64,
}

impl ProgressPrinter<'_> {
    pub fn new(ui: &dyn UI) -> ProgressPrinter<'_> {
        let now = Instant::now();
        ProgressPrinter {
            ui,
            start_time: now,
            stamps: VecDeque::from_iter([(now, 0u64)]),
            last_printed_period: -1,
            filesize: None,
            printed_progress_at_least_once: false,
            written_bytes: 0,
        }
    }

    pub fn set_filesize(&mut self, filesize: Option<u64>) {
        self.filesize = filesize;
    }

    pub fn print_file_header(
        &mut self,
        input_path: &Path,
        output_path: Option<&Path>,
        file_idx: usize,
        total_files: usize,
    ) {
        let header = format!(
            "{} -> {} ({}/{})",
            printable(input_path.as_os_str()),
            output_path.map_or("(error)".into(), |path| printable(path.as_os_str())),
            file_idx + 1,
            total_files
        );
        self.ui.println(PROGRESS_VERBOSITY, &header).ok();
    }

    /// The header for the encryption of a directory.
    pub fn print_tree_encryption_header(
        &mut self,
        directory: &Path,
        archive: &Path,
        job_idx: usize,
        total_jobs: usize,
    ) {
        let from = format!("{}/", printable(directory.as_os_str()));
        self.print_tree_header(&from, &printable(archive.as_os_str()), job_idx, total_jobs);
    }

    /// The header for the restore of a directory, with the name that it really gets.
    pub fn print_tree_restore_header(
        &mut self,
        archive: &Path,
        directory: &Path,
        job_idx: usize,
        total_jobs: usize,
    ) {
        let to = format!("{}/", printable(directory.as_os_str()));
        self.print_tree_header(&printable(archive.as_os_str()), &to, job_idx, total_jobs);
    }

    fn print_tree_header(&self, from: &str, to: &str, job_idx: usize, total_jobs: usize) {
        let mut header = format!("{from} -> {to}");
        if total_jobs > 1 {
            header += &format!(" ({}/{})", job_idx + 1, total_jobs);
        }
        self.ui.println(PROGRESS_VERBOSITY, &header).ok();
    }

    pub fn print_progress(&mut self, written_bytes: usize) {
        self.written_bytes += written_bytes as u64;
        let now = Instant::now();
        let elapsed = now - self.start_time;

        let period_id = (elapsed.as_millis() / PRINT_PERIOD.as_millis()) as i64;
        if period_id == self.last_printed_period {
            *self.stamps.back_mut().unwrap() = (now, self.written_bytes);
        } else {
            self.last_printed_period = period_id;
            self.stamps.push_back((now, self.written_bytes));
            if self.stamps.len() > KEEP_STAMPS_COUNT {
                self.stamps.pop_front();
            }

            self.print_progress_line(false);
        }
    }

    /// Ends the progress line and prints one of the summaries below it.
    pub fn finish(self, summary: &str) {
        let ui = self.ui;
        drop(self);
        ui.println(PROGRESS_VERBOSITY, summary).ok();
    }

    fn print_progress_line(&mut self, is_final: bool) {
        // Calculate the average over the last KEEP_STAMPS_COUNT periods.
        let mut speed = None;
        let (end_period_time, end_period_progress) = *self.stamps.back().unwrap();
        let (start_period_time, start_period_progress) = *self.stamps.front().unwrap();
        let delta_time = (end_period_time - start_period_time).as_millis() as u64;
        let delta_progress = end_period_progress - start_period_progress;
        if delta_time > 1000 {
            speed = Some(delta_progress * 1000 / delta_time);
        }

        // Adjust end_period_progress to be < filesize and equal to it on final call.
        let written_bytes = if let Some(filesize) = self.filesize {
            if end_period_progress > filesize {
                filesize
            } else {
                end_period_progress
            }
        } else {
            end_period_progress
        };

        let eta = Self::calc_eta(self.filesize, written_bytes, speed);

        // Write the progress line
        let s = Self::format_progress_line(written_bytes, self.filesize, speed, eta);
        self.ui
            .println_progress(PROGRESS_VERBOSITY, &s, is_final)
            .ok();
        self.printed_progress_at_least_once = true;
    }

    fn calc_eta(filesize: Option<u64>, written_bytes: u64, speed: Option<u64>) -> Option<Duration> {
        let speed = speed.filter(|s| *s > 0)?;
        let filesize = filesize?;
        let remaining = filesize - written_bytes;
        let eta_secs = remaining.div_ceil(speed);
        Some(Duration::from_secs(eta_secs))
    }

    fn format_progress_line(
        written_bytes: u64,
        filesize: Option<u64>,
        speed: Option<u64>,
        eta: Option<Duration>,
    ) -> String {
        let percent = if let Some(filesize) = filesize {
            let filesize = std::cmp::max(filesize, 1);
            let ratio = (written_bytes as f64) / (filesize as f64);
            format!("{:.1}", f64::min(ratio, 1.0) * 100.0)
        } else {
            "---".into()
        };

        format!(
            "   {:>5} % {:>14} {:>16}   {}",
            percent,
            human_size(written_bytes),
            speed
                .map(|s| format!("{}/s", human_size(s)))
                .unwrap_or_default(),
            eta.map(|d| format!("ETA  {:}s", util::human_duration(d)))
                .unwrap_or_default(),
        )
    }
}

impl Drop for ProgressPrinter<'_> {
    fn drop(&mut self) {
        if self.printed_progress_at_least_once {
            self.print_progress_line(true);
        }
    }
}

pub fn encrypted_summary(stats: &TreeStats) -> String {
    format!("Encrypted {}. Original folder kept.", count_entries(stats))
}

pub fn verified_summary(stats: &TreeStats) -> String {
    format!("Verified {}.", count_entries(stats))
}

/// `size` is the size of the decrypted content.
pub fn verified_file_summary(path: &Path, size: u64) -> String {
    format!(
        "Verified {} ({}).",
        printable(path.as_os_str()),
        human_size(size)
    )
}

/// `kept` is what had the first name, if another one was used.
pub fn restored_summary(stats: &TreeStats, kept: Option<&str>) -> String {
    let note = kept.map_or(String::new(), |kept| {
        format!(" Existing {kept} left untouched.")
    });
    format!("Restored {}.{note}", count_entries(stats))
}

fn count_entries(stats: &TreeStats) -> String {
    fn count(number: u64, noun: &str) -> String {
        let plural = if number == 1 { "" } else { "s" };
        format!("{number} {noun}{plural}")
    }
    format!(
        "{} and {}",
        count(stats.files, "file"),
        count(stats.directories, "subfolder")
    )
}

fn human_size(bytes: u64) -> String {
    util::human_file_size(usize::try_from(bytes).unwrap_or(usize::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_helpers::{PrintType, TestUI};

    fn stats(files: u64, directories: u64) -> TreeStats {
        TreeStats {
            files,
            directories,
            bytes: 0,
        }
    }

    #[test]
    fn summaries() {
        assert_eq!(
            encrypted_summary(&stats(148, 12)),
            "Encrypted 148 files and 12 subfolders. Original folder kept."
        );
        assert_eq!(
            verified_summary(&stats(1, 1)),
            "Verified 1 file and 1 subfolder."
        );
        assert_eq!(
            restored_summary(&stats(0, 1), None),
            "Restored 0 files and 1 subfolder."
        );
        assert_eq!(
            restored_summary(&stats(1, 0), Some("folder")),
            "Restored 1 file and 0 subfolders. Existing folder left untouched."
        );
        assert_eq!(
            verified_file_summary("a\nb.ryp".as_ref(), 5 << 30),
            "Verified a\\u{a}b.ryp (5.00 GiB)."
        );
    }

    #[test]
    fn headers_and_final_lines() {
        let ui = TestUI::new();
        let mut printer = ProgressPrinter::new(&ui);
        printer.print_file_header("a\tb".as_ref(), Some("c".as_ref()), 0, 1);
        printer.print_tree_encryption_header("Photos".as_ref(), "Photos.ryp".as_ref(), 0, 1);
        printer.print_tree_encryption_header("Photos".as_ref(), "Photos.ryp".as_ref(), 0, 3);
        printer.print_tree_restore_header(
            "Photos.ryp".as_ref(),
            "Photos (restored)".as_ref(),
            1,
            2,
        );
        printer.print_progress(10);
        printer.finish("Done.");

        let lines = ui.printed_lines.borrow();
        let log: Vec<&str> = lines
            .iter()
            .filter(|(kind, ..)| matches!(kind, PrintType::Log { .. }))
            .map(|(_, line, _)| line.as_str())
            .collect();
        assert_eq!(
            log,
            [
                "a\\u{9}b -> c (1/1)",
                "Photos/ -> Photos.ryp",
                "Photos/ -> Photos.ryp (1/3)",
                "Photos.ryp -> Photos (restored)/ (2/2)",
                "Done.",
            ]
        );
        // The progress line has ended before the last line.
        assert!(matches!(
            lines[lines.len() - 2].0,
            PrintType::Progress { finish: true, .. }
        ));
    }

    #[test]
    fn calc_eta_zero_speed() {
        assert_eq!(ProgressPrinter::calc_eta(Some(100), 0, Some(0)), None);
        assert_eq!(ProgressPrinter::calc_eta(Some(100), 0, None), None);
        assert_eq!(ProgressPrinter::calc_eta(None, 0, Some(10)), None);
        assert_eq!(
            ProgressPrinter::calc_eta(Some(100), 0, Some(10)),
            Some(Duration::from_secs(10))
        );
        assert_eq!(
            ProgressPrinter::calc_eta(Some(100), 95, Some(10)),
            Some(Duration::from_secs(1))
        );
    }

    #[test]
    fn zero_speed_progress_line_does_not_panic() {
        let ui = TestUI::new();
        let mut printer = ProgressPrinter::new(&ui);
        printer.set_filesize(Some(100));
        let now = Instant::now();
        if let Some(past) = now.checked_sub(Duration::from_secs(5)) {
            printer.stamps = VecDeque::from_iter([(past, 0u64), (now, 0u64)]);
            printer.print_progress_line(false);
        }
    }
}
