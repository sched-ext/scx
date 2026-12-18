// SPDX-License-Identifier: GPL-2.0

//! `cargo xtask catalog-dates`: the release step that writes the day
//! each scheduler's source code last changed into the shipped catalog,
//! from git, for scxtui to show.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use scx_catalog::Catalog;

/// Where the schedulers the catalog describes live.
const SCHED_DIRS: [&str; 2] = ["scheds/rust", "scheds/experimental"];
const CATALOG: &str = "services/catalog.json";
/// The copy the catalog crate's tests hold the shipped file to.
const FIXTURE: &str = "rust/scx_catalog/fixtures/catalog/valid/shipped.json";
/// A commit that touches more schedulers than this is a sweep across
/// the tree (a version bump, a dependency update, a reformat), not
/// work on any one of them.
const MAX_SCHEDULERS_PER_CHANGE: usize = 2;

#[derive(clap::Args)]
pub struct CatalogDatesArgs {
    /// The checkout to read and write; this workspace when absent
    #[arg(long)]
    root: Option<PathBuf>,
}

pub fn catalog_dates_command(args: CatalogDatesArgs) -> Result<()> {
    let root = match args.root {
        Some(root) => root,
        None => crate::get_cargo_metadata()?
            .workspace_root
            .clone()
            .into_std_path_buf(),
    };
    let path = root.join(CATALOG);
    let text =
        fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
    let mut catalog = Catalog::parse(&text).with_context(|| path.display().to_string())?;

    let days = last_changes(&root)?;
    for name in days.keys() {
        if catalog.tier(name) == scx_catalog::Tier::Unknown && !catalog.is_hidden(name) {
            bail!(
                "{name} is in the tree but not in {CATALOG}: put it in a stable category, in \
experimental, or in hidden first"
            );
        }
    }
    for (name, day) in &days {
        if let Some(old) = catalog.updated.get(name).filter(|old| *old != day) {
            println!("{name}: {old} -> {day}");
        }
    }
    catalog.updated = days;
    catalog.validate()?;
    let rendered = catalog.render()?;
    for file in [CATALOG, FIXTURE] {
        let file = root.join(file);
        fs::write(&file, &rendered).with_context(|| format!("cannot write {}", file.display()))?;
    }
    Ok(())
}

/// The day each scheduler in the tree last changed on its own: the
/// newest commit, merges aside, that changes a file of its directory
/// other than its Cargo.toml and touches no more than
/// [`MAX_SCHEDULERS_PER_CHANGE`] schedulers' directories, by committer
/// date in UTC. One that never changed on its own has the day it
/// arrived.
fn last_changes(root: &Path) -> Result<BTreeMap<String, String>> {
    if git(root, &["rev-parse", "--is-shallow-repository"])?.trim() == "true" {
        bail!(
            "{} is a shallow clone: its history cannot date the schedulers",
            root.display()
        );
    }
    let mut args = vec![
        "log",
        "--no-merges",
        "--no-show-signature",
        "--date=format-local:%Y-%m-%d",
        "--format=%x00%cd",
        "--name-only",
        "--",
    ];
    args.extend(SCHED_DIRS);
    let log = git(root, &args)?;

    let mut own: BTreeMap<String, String> = BTreeMap::new();
    let mut arrived: BTreeMap<String, String> = BTreeMap::new();
    // Newest first: the first qualifying commit is the last change, and
    // the last commit seen is the one that added the scheduler.
    for commit in log.split('\0').skip(1) {
        let mut lines = commit.lines();
        let day = lines.next().context("a commit without a date")?;
        // Each scheduler the commit touches, and whether it changed
        // more than the scheduler's Cargo.toml.
        let mut touched: BTreeMap<&str, bool> = BTreeMap::new();
        for (name, rest) in lines.filter_map(scheduler_file) {
            *touched.entry(name).or_default() |= rest != "Cargo.toml";
        }
        for name in touched.keys() {
            arrived.insert((*name).to_owned(), day.to_owned());
        }
        if touched.len() <= MAX_SCHEDULERS_PER_CHANGE {
            for (name, _) in touched.into_iter().filter(|(_, beyond)| *beyond) {
                own.entry(name.to_owned()).or_insert_with(|| day.to_owned());
            }
        }
    }

    let mut days = BTreeMap::new();
    for name in schedulers(root)? {
        let day = own
            .get(&name)
            .or_else(|| arrived.get(&name))
            .with_context(|| format!("{name} has no commit in the history"))?;
        days.insert(name, day.clone());
    }
    Ok(days)
}

/// `scheds/<dir>/scx_<name>/<rest>` as the scheduler and the rest.
fn scheduler_file(path: &str) -> Option<(&str, &str)> {
    let path = SCHED_DIRS
        .iter()
        .find_map(|dir| path.strip_prefix(dir)?.strip_prefix('/'))?;
    let (name, rest) = path.split_once('/')?;
    name.starts_with("scx_").then_some((name, rest))
}

/// The `scx_*` directories under [`SCHED_DIRS`].
fn schedulers(root: &Path) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for dir in SCHED_DIRS {
        let dir = root.join(dir);
        for entry in fs::read_dir(&dir).with_context(|| format!("cannot read {}", dir.display()))? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("scx_") && entry.file_type()?.is_dir() {
                names.insert(name);
            }
        }
    }
    Ok(names)
}

fn git(root: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .env("TZ", "UTC")
        .output()
        .context("cannot run git")?;
    if !out.status.success() {
        bail!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    String::from_utf8(out.stdout).context("git printed something other than UTF-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTED: &str = r#"{"version":3,"profiles":[{"id":"default","label":"Default"}],
  "stable":[{"id":"general","label":"General",
             "schedulers":["scx_a","scx_b","scx_c","scx_e"]}],
  "experimental":["scx_d"],"hidden":["scx_h"]}
"#;

    /// A fresh checkout holding the catalog and the fixture's
    /// directory.
    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "xtask-catalog-dates-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(d.join("services")).unwrap();
        fs::create_dir_all(d.join(FIXTURE).parent().unwrap()).unwrap();
        fs::write(d.join(CATALOG), LISTED).unwrap();
        run_git(&d, &["init", "-q"], None);
        d
    }

    /// git with no configuration but this test's, so that the signing
    /// or hooks of whoever runs the tests stay out of it.
    fn run_git(root: &Path, args: &[&str], date: Option<&str>) {
        let mut command = Command::new("git");
        command
            .arg("-C")
            .arg(root)
            .args([
                "-c",
                "user.name=scx",
                "-c",
                "user.email=scx@example.invalid",
            ])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1");
        if let Some(date) = date {
            command
                .env("GIT_AUTHOR_DATE", date)
                .env("GIT_COMMITTER_DATE", date);
        }
        let out = command.output().unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Changes each file and commits them together on `day`.
    fn commit(root: &Path, day: &str, files: &[&str]) {
        for file in files {
            let path = root.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let old = fs::read_to_string(&path).unwrap_or_default();
            fs::write(&path, format!("{old}{day}\n")).unwrap();
        }
        run_git(root, &["add", "-A"], None);
        run_git(
            root,
            &["commit", "-q", "-m", day],
            Some(&format!("{day}T12:00:00Z")),
        );
    }

    fn src(name: &str) -> String {
        format!("scheds/rust/{name}/src/main.rs")
    }

    fn dates(root: &Path) -> Result<()> {
        catalog_dates_command(CatalogDatesArgs {
            root: Some(root.to_owned()),
        })
    }

    /// Each scheduler has the day of its newest change of its own: one
    /// that changes more than its Cargo.toml and touches no more than
    /// two schedulers. A sweep across three does not count, a scheduler
    /// that never changed on its own has the day it arrived, and a
    /// hidden one has its day like any other. Both files are written,
    /// alike.
    #[test]
    fn each_scheduler_has_the_day_of_its_last_change_of_its_own() {
        let root = scratch("dated");
        let d = "scheds/experimental/scx_d/src/main.rs";
        commit(
            &root,
            "2026-01-05",
            &[
                &src("scx_a"),
                &src("scx_b"),
                &src("scx_c"),
                &src("scx_e"),
                &src("scx_h"),
                d,
            ],
        );
        commit(&root, "2026-01-10", &[&src("scx_a")]);
        commit(&root, "2026-02-02", &[&src("scx_b"), &src("scx_c")]);
        commit(&root, "2026-03-01", &["scheds/rust/scx_a/Cargo.toml"]);
        commit(
            &root,
            "2026-04-01",
            &[&src("scx_a"), &src("scx_b"), &src("scx_c")],
        );
        commit(&root, "2026-05-05", &[&src("scx_h")]);
        commit(&root, "2026-07-07", &[d]);

        dates(&root).unwrap();
        let text = fs::read_to_string(root.join(CATALOG)).unwrap();
        assert_eq!(fs::read_to_string(root.join(FIXTURE)).unwrap(), text);
        let catalog = Catalog::parse(&text).unwrap();
        assert_eq!(catalog.render().unwrap(), text);
        assert_eq!(
            catalog
                .updated
                .iter()
                .map(|(name, day)| (name.as_str(), day.as_str()))
                .collect::<Vec<_>>(),
            [
                ("scx_a", "2026-01-10"),
                ("scx_b", "2026-02-02"),
                ("scx_c", "2026-02-02"),
                ("scx_d", "2026-07-07"),
                ("scx_e", "2026-01-05"),
                ("scx_h", "2026-05-05"),
            ]
        );

        // Run again after a change of d's own: the day moves.
        commit(&root, "2026-09-09", &[d]);
        dates(&root).unwrap();
        let catalog = Catalog::parse(&fs::read_to_string(root.join(CATALOG)).unwrap()).unwrap();
        assert_eq!(catalog.updated["scx_d"], "2026-09-09");
        fs::remove_dir_all(&root).unwrap();
    }

    /// A scheduler in the tree that the catalog does not list stops the
    /// step, by name, and nothing is written.
    #[test]
    fn a_scheduler_the_catalog_does_not_list_stops_the_step() {
        let root = scratch("unlisted");
        commit(
            &root,
            "2026-01-05",
            &[
                &src("scx_a"),
                &src("scx_b"),
                &src("scx_c"),
                &src("scx_e"),
                &src("scx_f"),
                "scheds/experimental/scx_d/src/main.rs",
            ],
        );
        let msg = format!("{:#}", dates(&root).unwrap_err());
        assert!(
            msg.contains("scx_f") && msg.contains("not in services/catalog.json"),
            "{msg}"
        );
        assert_eq!(fs::read_to_string(root.join(CATALOG)).unwrap(), LISTED);
        assert!(!root.join(FIXTURE).exists());
        fs::remove_dir_all(&root).unwrap();
    }
}
