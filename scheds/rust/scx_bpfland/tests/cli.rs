// SPDX-License-Identifier: GPL-2.0

use std::process::Command;

#[test]
fn monitor_reports_connection_failure() {
    // A missing socket is retried. A non-directory in its path is fatal.
    let output = Command::new(env!("CARGO_BIN_EXE_scx_bpfland"))
        .args(["--monitor", "1"])
        .env("SCX_STATS_BASE_PATH", "/dev/null")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1), "{output:?}");
}
