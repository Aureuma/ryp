//! Turns the samples of one benchmark run into a record of `benchmarks/HISTORY.md`, the Benchmarks
//! section of the README, and the verdict of the release check.

use serde::{Deserialize, Serialize};
use std::fmt::Write;

/// A release fails when the median of a metric drops by more than this share of the baseline code.
pub const THRESHOLD: f64 = 0.20;

const README_START: &str = "<!-- benchmarks:start -->\n";
const README_END: &str = "<!-- benchmarks:end -->";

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
    pub metrics: Vec<Metric>,
    /// Markdown table that compares ryp with other tools.
    pub other_tools: String,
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
    medians: Vec<(String, f64)>,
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
                let value = cells[2].split(' ').next().unwrap().parse().unwrap();
                (cells[1].to_string(), value)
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
        let (_, past) = self.medians.iter().find(|(name, _)| *name == metric.name)?;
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
            write!(out, ", BASELINE {}", self.baseline_ref).unwrap();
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
        if !self.other_tools.is_empty() {
            write!(
                out,
                "\nOther tools on the same machine, one 256 MiB file, best of three:\n\n{}\n",
                self.other_tools.trim()
            )
            .unwrap();
        }
        out
    }

    /// The README with the text between its two markers replaced by this run.
    pub fn update_readme(&self, readme: &str) -> String {
        let start = readme.find(README_START).expect("no start marker") + README_START.len();
        let end = start + readme[start..].find(README_END).expect("no end marker");
        let mut section = format!(
            "As of {}: ryp {} on {}.\n\n| Metric | Median | Against the {} code, same run |\n|---|--:|--:|\n",
            self.date.split(' ').next().unwrap(),
            self.version,
            self.runner,
            self.baseline_ref,
        );
        for metric in &self.metrics {
            writeln!(
                section,
                "| {} | {} {} | {} |",
                metric.name,
                rate(median(&metric.samples)),
                metric.unit,
                metric.change().map_or("baseline".into(), percent),
            )
            .unwrap();
        }
        if !self.other_tools.is_empty() {
            write!(
                section,
                "\nOther tools on the same machine, one 256 MiB file, best of three:\n\n{}\n",
                self.other_tools.trim()
            )
            .unwrap();
        }
        format!("{}{section}{}", &readme[..start], &readme[end..])
    }
}
