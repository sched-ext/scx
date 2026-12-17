// SPDX-License-Identifier: GPL-2.0
//! The files under /run/scx_flow that hold saved limits, shared by freqcap.rs
//! and pmqos.rs.
//!
//! Each such file starts with the pid of the process that wrote it, then has
//! one "path value" line for each limit that was replaced. A file whose owner
//! still runs belongs to a scheduler that uses the limits right now, so
//! another scx_flow must not write them back. A file whose owner is gone was
//! left by a run that was killed. This file also writes, reads and removes
//! them, so that both users keep the same format.
//!
//! Copyright (c) 2026 Galih Tama <galpt@v.recipes>

use std::fmt::Display;
use std::fs;
use std::path::Path;

use log::warn;

const PROC_DIR: &str = "/proc";

/// The name of the process that owns a file, as /proc/<pid>/comm shows it.
const OWNER_COMM: &str = "scx_flow";

/// The first line of a saved file written by the process @pid.
fn first_line(pid: u32) -> String {
    format!("{pid}\n")
}

/// The contents of a saved file written by the process @pid, which replaced
/// the (path, old value) pairs of @limits.
pub fn saved_text<P: Display, V: Display>(
    pid: u32,
    limits: impl IntoIterator<Item = (P, V)>,
) -> String {
    std::iter::once(first_line(pid))
        .chain(
            limits
                .into_iter()
                .map(|(path, old)| format!("{path} {old}\n")),
        )
        .collect()
}

/// The (path, old value) lines of @text that @keep accepts. The line with
/// the pid has no space in it, so it is never one of them.
pub fn parse_saved(text: &str, keep: impl Fn(&str, &str) -> bool) -> Vec<(&str, &str)> {
    text.lines()
        .filter_map(|line| line.split_once(' '))
        .filter(|(path, old)| keep(path, old))
        .collect()
}

/// Remove @saved, and its directory once nothing else is in it.
pub fn forget(saved: &Path) {
    if let Err(e) = fs::remove_file(saved) {
        warn!("failed to remove {}: {e}", saved.display());
    }
    if let Some(dir) = saved.parent() {
        let _ = fs::remove_dir(dir);
    }
}

/// A limit that restore() wrote back.
pub struct Restored {
    pub path: String,
    /// The value the limit had before, as the file showed it.
    pub from: String,
    /// The saved value that is back now.
    pub to: String,
}

/// Write back the limits of @saved that @keep accepts, and forget the file,
/// which is kept if any of them cannot be written. Returns the limits that
/// changed, in the order of the file. A limit that already has its saved
/// value is not one of them. The caller has made sure that no other scx_flow
/// owns the file.
pub fn restore(saved: &Path, keep: impl Fn(&str, &str) -> bool) -> Vec<Restored> {
    let Ok(text) = fs::read_to_string(saved) else {
        return Vec::new();
    };
    let mut restored = Vec::new();
    let mut failed = false;
    for (path, old) in parse_saved(&text, keep) {
        let cur = fs::read_to_string(path).unwrap_or_default();
        if cur.trim() == old {
            continue;
        }
        match fs::write(path, old) {
            Ok(()) => restored.push(Restored {
                path: path.to_string(),
                from: cur.trim().to_string(),
                to: old.to_string(),
            }),
            Err(e) => {
                warn!("failed to restore {old} in {path}: {e}");
                failed = true;
            }
        }
    }
    if !failed {
        forget(saved);
    }
    restored
}

/// The pid on the first line of @saved, if it is another scx_flow that runs
/// now. The pid of this process does not count, nor does one that is gone or
/// was reused by some other program, nor does a file without a pid.
pub fn live_owner(saved: &Path) -> Option<u32> {
    live_owner_in(saved, Path::new(PROC_DIR), std::process::id())
}

/// live_owner() with the process list in @proc_dir, and @me as the pid of
/// this process.
fn live_owner_in(saved: &Path, proc_dir: &Path, me: u32) -> Option<u32> {
    let text = fs::read_to_string(saved).ok()?;
    let pid: u32 = text.lines().next()?.parse().ok()?;
    let comm = fs::read_to_string(proc_dir.join(pid.to_string()).join("comm")).ok()?;
    (pid != me && comm.trim() == OWNER_COMM).then_some(pid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A fake /proc in a new temp dir, with an entry for @pid whose comm is
    /// @comm, and a saved file that starts with @first.
    fn fake(name: &str, first: &str, pid: u32, comm: &str) -> (PathBuf, PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!("scx_flow_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let proc_dir = root.join("proc");
        fs::create_dir_all(proc_dir.join(pid.to_string())).unwrap();
        fs::write(proc_dir.join(format!("{pid}/comm")), format!("{comm}\n")).unwrap();
        let saved = root.join("run/saved");
        fs::create_dir_all(saved.parent().unwrap()).unwrap();
        fs::write(&saved, format!("{first}/some/path 1\n")).unwrap();
        (root, proc_dir, saved)
    }

    #[test]
    fn saved_file_round_trip() {
        let root = std::env::temp_dir().join(format!("scx_flow_saved_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let (a, b) = (root.join("a"), root.join("b"));
        let saved = root.join("run/saved");
        fs::write(&a, "1").unwrap();
        fs::write(&b, "2").unwrap();

        let text = saved_text(4242, [(a.display(), 10), (b.display(), 20)]);
        assert!(text.starts_with(&first_line(4242)));
        let any = |_: &str, _: &str| true;
        assert_eq!(parse_saved(&text, any).len(), 2);
        let only_b = |path: &str, _: &str| path.ends_with("/b");
        assert_eq!(parse_saved(&text, only_b).len(), 1);

        fs::create_dir_all(saved.parent().unwrap()).unwrap();
        fs::write(&saved, &text).unwrap();
        let back = restore(&saved, any);
        assert_eq!(back.len(), 2);
        assert_eq!((back[0].from.as_str(), back[0].to.as_str()), ("1", "10"));
        assert!(back[1].path.ends_with("/b"));
        assert_eq!(fs::read_to_string(&a).unwrap(), "10");
        assert_eq!(fs::read_to_string(&b).unwrap(), "20");
        assert!(!saved.exists());
        assert!(restore(&saved, any).is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn running_owner_is_found() {
        let (root, proc_dir, saved) = fake("own_live", &first_line(4242), 4242, "scx_flow");
        assert_eq!(live_owner_in(&saved, &proc_dir, 777), Some(4242));
        // A process does not own a file that it wrote itself.
        assert_eq!(live_owner_in(&saved, &proc_dir, 4242), None);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn other_owners_are_left_behind() {
        // The pid was reused by some other program.
        let (root, proc_dir, saved) = fake("own_reused", &first_line(4242), 4242, "bash");
        assert_eq!(live_owner_in(&saved, &proc_dir, 777), None);
        // The owner is gone, as it was killed.
        assert_eq!(live_owner_in(&saved, &root.join("none"), 777), None);
        let _ = fs::remove_dir_all(&root);

        // The file has no pid, or does not exist.
        let (root, proc_dir, saved) = fake("own_nopid", "", 4242, "scx_flow");
        assert_eq!(live_owner_in(&saved, &proc_dir, 777), None);
        assert_eq!(live_owner_in(&root.join("missing"), &proc_dir, 777), None);
        let _ = fs::remove_dir_all(&root);
    }
}
