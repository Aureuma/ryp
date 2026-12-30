//! Turns the samples of one benchmark run into a record of `benchmarks/HISTORY.md`, the ryp rows of
//! the table in the README, and the verdict of the release check.

use serde::{Deserialize, Serialize};
use std::fmt::Write;

/// A release fails when the median of a metric drops by more than this share of the baseline code.
pub const THRESHOLD: f64 = 0.20;

#[derive(Serialize, Deserialize, Clone)]
pub struct Metric {
    pub name: String,
    pub unit: String,
    /// Rates, one per round. More is better.
    pub samples: Vec<f64>,
    /// Rates of the baseline code in the same rounds. Empty when the run measures the baseline itself.
    pub baseline_samples: Vec<f64>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Run {
    pub date: String,
    pub version: String,
    pub commit: String,
    pub rustc: String,
    pub libraries: Vec<String>,
    pub runner: String,
    pub url: String,
    pub rounds: usize,
    pub baseline_ref: String,
    pub baseline_version: String,
    pub metrics: Vec<Metric>,
}

pub fn median(samples: &[f64]) -> f64 {
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let middle = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[middle]
    } else {
        (sorted[middle - 1] + sorted[middle]) / 2.0
    }
}

fn rate(value: f64) -> String {
    if value < 100.0 {
        format!("{value:.1}")
    } else {
        format!("{value:.0}")
    }
}

fn percent(change: f64) -> String {
    format!("{:+.1} %", change * 100.0)
}

impl Metric {
    /// Change against the baseline code in the same run.
    pub fn change(&self) -> Option<f64> {
        (!self.baseline_samples.is_empty())
            .then(|| median(&self.samples) / median(&self.baseline_samples) - 1.0)
    }
}

/// What a later run needs from a record in the history.
struct Past {
    is_baseline: bool,
    runner: String,
    /// Name, median and unit.
    medians: Vec<(String, f64, String)>,
}

impl Past {
    fn parse(section: &str) -> Past {
        let runner = section
            .lines()
            .find_map(|line| line.strip_prefix("- Runner: "))
            .expect("record without a runner");
        let medians: Vec<_> = section
            .lines()
            .skip_while(|line| !line.starts_with("| Metric |"))
            .skip(2)
            .take_while(|line| line.starts_with('|'))
            .map(|line| {
                let cells: Vec<&str> = line.split('|').map(str::trim).collect();
                let (value, unit) = cells[2].split_once(' ').unwrap();
                (cells[1].into(), value.parse().unwrap(), unit.into())
            })
            .collect();
        assert!(!medians.is_empty(), "record without metrics");
        Past {
            is_baseline: section.lines().next().unwrap().contains(", BASELINE "),
            runner: runner.to_string(),
            medians,
        }
    }

    /// Change of a metric since this record, if both ran on the same class of machine.
    fn change(&self, run: &Run, metric: &Metric) -> Option<f64> {
        let (_, past, _) = self
            .medians
            .iter()
            .find(|(name, _, unit)| *name == metric.name && *unit == metric.unit)?;
        (self.runner == run.runner).then(|| median(&metric.samples) / past - 1.0)
    }
}

impl Run {
    fn is_baseline(&self) -> bool {
        self.metrics.iter().all(|m| m.baseline_samples.is_empty())
    }

    /// Metrics that dropped by more than the threshold.
    pub fn regressions(&self) -> Vec<String> {
        self.metrics
            .iter()
            .filter_map(|metric| {
                let change = metric.change()?;
                (change < -THRESHOLD).then(|| format!("{} {}", metric.name, percent(change)))
            })
            .collect()
    }

    fn verdict(&self, override_reason: &str) -> String {
        let regressions = self.regressions();
        let base = &self.baseline_ref;
        let limit = THRESHOLD * 100.0;
        if self.is_baseline() {
            "none, this record is the baseline".into()
        } else if regressions.is_empty() {
            format!("passed, no metric is more than {limit} % below the {base} code")
        } else {
            let list = regressions.join(", ");
            if override_reason.is_empty() {
                format!("FAILED, more than {limit} % below the {base} code: {list}")
            } else {
                format!(
                    "OVERRIDDEN, more than {limit} % below the {base} code: {list}. Reason: {override_reason}"
                )
            }
        }
    }

    /// The section to add at the end of the history.
    pub fn record(&self, history: &str, override_reason: &str) -> String {
        let past: Vec<Past> = history.split("\n## ").skip(1).map(Past::parse).collect();
        let baseline = past.iter().rfind(|past| past.is_baseline);
        let previous = past.last();
        let cell = |change: Option<f64>| change.map_or("n/a".into(), percent);

        let mut out = format!("\n## {} UTC, ryp {}", self.date, self.version);
        if self.is_baseline() {
            write!(out, ", BASELINE {} on enwik9", self.baseline_ref).unwrap();
        }
        let commit = &self.commit;
        let base = &self.baseline_ref;
        write!(
            out,
            "\n\n- Commit: [`{commit}`](https://github.com/Aureuma/ryp/commit/{commit})\n\
             - Rust: {}\n- Libraries: {}\n- Runner: {}\n- Run: {}, median of {} rounds\n- Check: {}\n\n\
             | Metric | Median | {base} code, same run | Change, same run | Since BASELINE record | Since previous record |\n\
             |---|--:|--:|--:|--:|--:|\n",
            self.rustc,
            self.libraries.join(", "),
            self.runner,
            self.url,
            self.rounds,
            self.verdict(override_reason),
        )
        .unwrap();
        for metric in &self.metrics {
            let Metric { name, unit, .. } = metric;
            let base = if metric.baseline_samples.is_empty() {
                "n/a".into()
            } else {
                format!("{} {unit}", rate(median(&metric.baseline_samples)))
            };
            writeln!(
                out,
                "| {name} | {} {unit} | {base} | {} | {} | {} |",
                rate(median(&metric.samples)),
                cell(metric.change()),
                cell(baseline.and_then(|past| past.change(self, metric))),
                cell(previous.and_then(|past| past.change(self, metric))),
            )
            .unwrap();
        }
        out
    }

    /// The README with the rows that start with `| ryp ` replaced by both versions of this run.
    pub fn update_readme(&self, readme: &str) -> String {
        let mut rows = String::new();
        for (version, own) in [(&self.version, true), (&self.baseline_version, false)] {
            for option in ["", " `--fast`"] {
                let speed = |verb: &str| {
                    let name = format!("{verb}, enwik9 stream{option}");
                    let metric = self
                        .metrics
                        .iter()
                        .find(|metric| metric.name == name)
                        .unwrap();
                    let samples = if own {
                        &metric.samples
                    } else {
                        &metric.baseline_samples
                    };
                    rate(median(samples))
                };
                writeln!(
                    rows,
                    "| ryp {version}{option} | {} | {} | the program, enwik9 | {}, measured locally on {} |",
                    speed("Encrypt"),
                    speed("Decrypt"),
                    self.runner,
                    self.date.split(' ').next().unwrap(),
                )
                .unwrap();
            }
        }
        let start = readme.find("\n| ryp ").expect("no ryp rows in the README") + 1;
        let old: usize = readme[start..]
            .split_inclusive('\n')
            .take_while(|line| line.starts_with("| ryp "))
            .map(str::len)
            .sum();
        format!("{}{rows}{}", &readme[..start], &readme[start + old..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(samples: &[f64], baseline_samples: &[f64], runner: &str) -> Run {
        Run {
            date: "2027-01-02 03:04".into(),
            version: "0.11.0".into(),
            commit: "0123abc".into(),
            rustc: "rustc 1.0.0".into(),
            libraries: vec!["libsodium 1.0.0".into()],
            runner: runner.into(),
            url: "local".into(),
            rounds: samples.len(),
            baseline_ref: "v0.10.0".into(),
            baseline_version: "0.10.0".into(),
            metrics: vec![Metric {
                name: "Encrypt, 1 MiB files".into(),
                unit: "MB/s".into(),
                samples: samples.to_vec(),
                baseline_samples: baseline_samples.to_vec(),
            }],
        }
    }

    #[test]
    fn check_uses_medians_and_the_threshold() {
        let base = [1000.0, 1000.0, 1000.0];
        assert!(
            run(&[810.0, 810.0, 1.0], &base, "a")
                .regressions()
                .is_empty()
        );
        assert!(
            run(&[5000.0, 5000.0, 5000.0], &base, "a")
                .regressions()
                .is_empty()
        );
        let slow = run(&[790.0, 9000.0, 790.0], &base, "a");
        assert_eq!(slow.regressions(), ["Encrypt, 1 MiB files -21.0 %"]);
    }

    #[test]
    fn records_compare_with_the_baseline_and_the_previous_record() {
        let mut history = String::from("# History\n\nNotes.\n");
        history += &run(&[1000.0], &[], "a").record(&history, "");
        assert!(
            history.contains("## 2027-01-02 03:04 UTC, ryp 0.11.0, BASELINE v0.10.0 on enwik9\n")
        );
        history += &run(&[2000.0], &[1000.0], "a").record(&history, "");
        let third = run(&[1500.0], &[1200.0], "a").record(&history, "");
        let row = "| Encrypt, 1 MiB files | 1500 MB/s | 1200 MB/s | +25.0 % | +50.0 % | -25.0 % |";
        assert!(third.contains(row), "{third}");
        assert!(!third.contains("BASELINE v0.10.0"));

        let other_machine = run(&[1500.0], &[1200.0], "b").record(&history, "");
        assert!(
            other_machine.contains("| +25.0 % | n/a | n/a |"),
            "{other_machine}"
        );
    }

    #[test]
    fn record_names_failures_and_overrides() {
        let slow = run(&[500.0], &[1000.0], "a");
        let failed = slow.record("", "");
        assert!(failed.contains("- Check: FAILED"), "{failed}");
        let overridden = slow.record("", "stronger cipher");
        assert!(overridden.contains("- Check: OVERRIDDEN"), "{overridden}");
        assert!(
            overridden.contains("-50.0 %. Reason: stronger cipher\n"),
            "{overridden}"
        );
    }

    #[test]
    fn stored_numbers_in_another_unit_are_not_compared() {
        let mut old = run(&[1000.0], &[], "a");
        old.metrics[0].unit = "MiB/s".into();
        let record = run(&[1000.0], &[1000.0], "a").record(&old.record("", ""), "");
        assert!(record.contains("| +0.0 % | n/a | n/a |"), "{record}");
    }

    #[test]
    fn readme_gets_new_rows_only_for_ryp() {
        let mut both = run(&[], &[], "a Mac");
        both.metrics = ["Encrypt", "Decrypt"]
            .iter()
            .flat_map(|verb| {
                ["", " `--fast`"].map(|option| format!("{verb}, enwik9 stream{option}"))
            })
            .zip([1.0, 2.0, 3.0, 4.0])
            .map(|(name, speed)| Metric {
                name,
                unit: "MB/s".into(),
                samples: vec![speed],
                baseline_samples: vec![speed * 10.0],
            })
            .collect();
        let readme = "top\n| Tool |\n|---|\n| ryp 0.1 | old |\n| age | 5 |\nryp end\n";
        let updated = both.update_readme(readme);
        assert!(
            updated.starts_with("top\n| Tool |\n|---|\n| ryp 0.11.0 | 1.0 | 3.0 | "),
            "{updated}"
        );
        assert!(
            updated.contains("\n| ryp 0.11.0 `--fast` | 2.0 | 4.0 | "),
            "{updated}"
        );
        assert!(
            updated.contains("\n| ryp 0.10.0 `--fast` | 20.0 | 40.0 | "),
            "{updated}"
        );
        assert!(updated.ends_with(" |\n| age | 5 |\nryp end\n"), "{updated}");
        assert!(!updated.contains("old"));
    }
}
