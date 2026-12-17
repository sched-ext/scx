// SPDX-License-Identifier: GPL-2.0
//! The startup log lines that come as a summary and then one line per item,
//! such as the "Topology:" and "Frequency:" lines, so that both are cut off
//! the same way on a big machine.
//!
//! Copyright (c) 2026 Galih Tama <galpt@v.recipes>

/// Lines of one kind logged before the rest is summarized.
pub const LOG_LINES: usize = 64;

/// @n with the noun @what, as in "1 CPU" and "16 CPUs".
pub fn count(n: usize, what: &str) -> String {
    if n == 1 {
        format!("1 {what}")
    } else {
        format!("{n} {what}s")
    }
}

/// Log @lines, which are a part of @total lines, with @tag in front of each.
/// A line at the end says how many were left out.
pub fn log_lines(level: log::Level, tag: &str, (lines, total): (Vec<String>, usize)) {
    let shown = lines.len();

    for line in lines {
        log::log!(level, "{tag}: {line}");
    }
    if total > shown {
        log::log!(level, "{tag}: ...+{} more", total - shown);
    }
}
