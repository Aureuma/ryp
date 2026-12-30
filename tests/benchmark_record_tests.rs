//! The benchmark history and the release check. The measuring itself runs in `benches/history`.

#[path = "../benches/history/record.rs"]
mod record;

use record::{Metric, Run};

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
        metrics: vec![Metric {
            name: "Encrypt, 1 MiB files".into(),
            unit: "MiB/s".into(),
            samples: samples.to_vec(),
            baseline_samples: baseline_samples.to_vec(),
        }],
        other_tools: "| `age` | 1.1 |".into(),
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
    assert!(history.contains("## 2027-01-02 03:04 UTC, ryp 0.11.0, BASELINE v0.10.0\n"));
    history += &run(&[2000.0], &[1000.0], "a").record(&history, "");
    let third = run(&[1500.0], &[1200.0], "a").record(&history, "");
    let row = "| Encrypt, 1 MiB files | 1500 MiB/s | 1200 MiB/s | +25.0 % | +50.0 % | -25.0 % |";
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
fn readme_changes_only_between_the_markers() {
    let readme = "top\n<!-- benchmarks:start -->\nold\n<!-- benchmarks:end -->\nbottom\n";
    let updated = run(&[1000.0], &[1000.0], "a").update_readme(readme);
    assert!(updated.starts_with("top\n<!-- benchmarks:start -->\nAs of 2027-01-02: ryp 0.11.0"));
    assert!(updated.ends_with("| `age` | 1.1 |\n<!-- benchmarks:end -->\nbottom\n"));
    assert!(!updated.contains("old"));
}
