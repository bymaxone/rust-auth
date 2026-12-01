//! Every Redis test container in the repository carries the label the stale-container sweep
//! selects on (layer: test support, tests).
//!
//! `scripts/sweep-test-containers.sh` removes only containers with this label, so a start site
//! without it leaks its container for good whenever the test binary is killed.

use std::fs;
use std::path::{Path, PathBuf};

/// The builder call every start site must make, as the sweep's label filter expects it.
const LABEL_CALL: &str = r#".with_label("one.bymax.test-container", "rust-auth")"#;

/// The image constructor a start site begins with, split so this file does not match itself.
fn start_marker() -> String {
    ["Redis::", "default()"].concat()
}

/// Every `.rs` file under `dir`, skipping build output and package installs.
fn rust_files(dir: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if path.is_dir() {
            if name != "target" && name != "node_modules" {
                rust_files(&path, found);
            }
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

/// The start sites in `source` whose builder chain, up to its `.start()`, lacks the label call,
/// and the number of start sites seen.
fn unlabelled_sites(source: &str) -> (Vec<usize>, usize) {
    let marker = start_marker();
    let (mut missing, mut seen) = (Vec::new(), 0);
    for (at, _) in source.match_indices(&marker) {
        seen += 1;
        let chain = &source[at..];
        let end = chain.find(".start()").unwrap_or(chain.len());
        if !chain[..end].contains(LABEL_CALL) {
            missing.push(source[..at].matches('\n').count() + 1);
        }
    }
    (missing, seen)
}

#[test]
fn every_redis_test_container_start_site_carries_the_sweep_label() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    rust_files(&root.join("examples"), &mut files);

    let (mut missing, mut seen) = (Vec::new(), 0);
    for file in &files {
        let Ok(source) = fs::read_to_string(file) else {
            continue;
        };
        let (lines, count) = unlabelled_sites(&source);
        seen += count;
        missing.extend(
            lines
                .iter()
                .map(|line| format!("{}:{line}", file.display())),
        );
    }

    assert!(
        seen > 0,
        "no Redis start site found under {}",
        root.display()
    );
    assert!(
        missing.is_empty(),
        "start sites without the sweep label: {missing:#?}"
    );
}

#[test]
fn a_chain_without_the_label_is_reported_and_one_with_it_is_not() {
    let marker = start_marker();
    let bare = format!("let c = {marker}.with_tag(\"8\").start().await;");
    let labelled = format!("let c = {marker}.with_tag(\"8\"){LABEL_CALL}.start().await;");
    assert_eq!(unlabelled_sites(&bare), (vec![1], 1));
    assert_eq!(unlabelled_sites(&labelled), (vec![], 1));
}
