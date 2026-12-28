// SPDX-License-Identifier: GPL-2.0

//! scxcli: the command-line front end of `scx_catalog`, and the one
//! program that changes what `scx.service` runs. Every other client
//! (scxtui, widgets, scripts) reads through `list` and `get` and writes
//! through `pkexec scxcli start|stop|run`.
//!
//! The argument parser is deliberately strict. `start` takes at most
//! one scheduler name, `stop` nothing, and nothing takes an option it
//! does not know, because pkexec tells the polkit actions apart by the
//! first argument alone and whatever follows runs as root.

#![deny(unsafe_code)]

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use scx_catalog::catalog::{DEFAULT_ID, validate_arg, validate_sched, validate_start_id};
use scx_catalog::{Current, Listing, Tier};

const USAGE: &str = "\
scxcli - sched_ext schedulers through scx.service

USAGE:
    scxcli list [--json]              The profiles and the current state
    scxcli list profiles [--json]     The same
    scxcli list all [--json]          Every installed scheduler
      --catalog PATH                  List with this catalog file instead
                                      of the installed one
    scxcli get [--json]               Show which scheduler is running
    scxcli start ID                   Start an entry of `list`: a profile
                                      by id, a scheduler from `list all`
                                      with its defaults, or `default` for
                                      the kernel's own (root, or pkexec)
    scxcli start                      Start the selected scheduler again
                                      after `stop` (root, or pkexec)
    scxcli stop                       Stop the scheduler, keep the selection
                                      for the next start (root, or pkexec)
    scxcli run SCHED [ARGS...]        Start a scheduler with these options
                                      (root, or pkexec)
    scxcli catalog show [--shipped]   The catalog in use (or the shipped
                                      one) as JSON, to edit and save back
    scxcli catalog save               Install the catalog on standard input
                                      as /etc/scx/catalog.json, whole
                                      (root, or pkexec)
    scxcli catalog reset              Remove /etc/scx/catalog.json, so the
                                      shipped catalog is in use again
                                      (root, or pkexec)
    scxcli -h | --help | -V | --version

Exit codes: 0 success, 1 failure, 2 usage, 3 permission denied.
See services/CATALOG.md in the scx repository for the file format and
the JSON output.
";

/// Process exit codes, part of the contract.
const EXIT_FAILURE: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_PERMISSION: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    List {
        what: ListWhat,
        json: bool,
        catalog: Option<PathBuf>,
    },
    Get {
        json: bool,
    },
    Start {
        id: Option<String>,
    },
    Stop,
    Run {
        sched: String,
        args: Vec<String>,
    },
    Catalog(CatalogOp),
    Help,
    Version,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CatalogOp {
    Show { shipped: bool },
    Save,
    Reset,
}

/// What `list` shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListWhat {
    Profiles,
    All,
}

/// A usage error: wrong arguments, exit code 2.
#[derive(Debug)]
struct Usage(String);

impl std::fmt::Display for Usage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Usage {}

fn usage<T>(msg: impl Into<String>) -> Result<T> {
    Err(Usage(msg.into()).into())
}

/// Parses `argv[1..]`.
fn parse(args: &[String]) -> Result<Command> {
    let Some((command, rest)) = args.split_first() else {
        return usage("missing command");
    };
    let only_json = |rest: &[String]| -> Result<bool> {
        match rest {
            [] => Ok(false),
            [flag] if flag == "--json" => Ok(true),
            [other, ..] => usage(format!("unexpected argument {other:?}")),
        }
    };
    match command.as_str() {
        "list" => {
            let (what, rest) = match rest.split_first() {
                Some((word, tail)) if word == "profiles" => (ListWhat::Profiles, tail),
                Some((word, tail)) if word == "all" => (ListWhat::All, tail),
                _ => (ListWhat::Profiles, rest),
            };
            // `--json` and `--catalog PATH`, each at most once, in any
            // order. `list` is the one command that takes a catalog of
            // the caller's choosing: it only reads.
            let mut json = false;
            let mut catalog = None;
            let mut rest = rest.iter();
            while let Some(arg) = rest.next() {
                match arg.as_str() {
                    "--json" if !json => json = true,
                    "--catalog" if catalog.is_none() => match rest.next() {
                        Some(path) if !path.is_empty() => catalog = Some(PathBuf::from(path)),
                        _ => return usage("--catalog takes a path"),
                    },
                    other => return usage(format!("unexpected argument {other:?}")),
                }
            }
            Ok(Command::List {
                what,
                json,
                catalog,
            })
        }
        "get" => Ok(Command::Get {
            json: only_json(rest)?,
        }),
        "stop" => match rest {
            [] => Ok(Command::Stop),
            _ => usage("stop takes no arguments"),
        },
        "start" => match rest {
            [] => Ok(Command::Start { id: None }),
            [id] => {
                validate_start_id(id).map_err(|err| Usage(format!("{err:#}")))?;
                Ok(Command::Start {
                    id: Some(id.clone()),
                })
            }
            _ => usage("start takes at most one id; options go through run or a profile"),
        },
        // `save` takes the file on standard input and nothing on the
        // command line, so scxcli never opens a path it was handed
        // under the catalog action; the trusted path is the only one
        // it writes.
        "catalog" => match rest {
            [op] if op == "show" => Ok(Command::Catalog(CatalogOp::Show { shipped: false })),
            [op, flag] if op == "show" && flag == "--shipped" => {
                Ok(Command::Catalog(CatalogOp::Show { shipped: true }))
            }
            [op] if op == "save" => Ok(Command::Catalog(CatalogOp::Save)),
            [op, ..] if op == "save" => usage("catalog save takes the catalog on standard input"),
            [op] if op == "reset" => Ok(Command::Catalog(CatalogOp::Reset)),
            [op, ..] if op == "show" || op == "reset" => {
                usage(format!("catalog {op} takes no other argument"))
            }
            _ => usage("catalog takes show [--shipped], save or reset"),
        },
        "run" => match rest {
            [] => usage("run takes a scheduler"),
            [sched, args @ ..] => {
                validate_sched(sched).map_err(|err| Usage(format!("{err:#}")))?;
                for arg in args {
                    validate_arg(arg).map_err(|err| Usage(format!("{err:#}")))?;
                }
                Ok(Command::Run {
                    sched: sched.clone(),
                    args: args.to_vec(),
                })
            }
        },
        "-h" | "--help" | "help" => Ok(Command::Help),
        "-V" | "--version" => Ok(Command::Version),
        other => usage(format!("unknown command {other:?}")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match parse(&args) {
        Ok(command) => command,
        Err(err) => {
            eprintln!("scxcli: {err:#}\n\n{USAGE}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    match execute(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("scxcli: {err:#}");
            ExitCode::from(if scx_catalog::permission_denied(&err) {
                EXIT_PERMISSION
            } else {
                EXIT_FAILURE
            })
        }
    }
}

fn execute(command: Command) -> Result<()> {
    let mut out = std::io::stdout().lock();
    match command {
        Command::Help => write!(out, "{USAGE}")?,
        Command::Version => writeln!(out, "scxcli {}", env!("CARGO_PKG_VERSION"))?,
        Command::List {
            what,
            json,
            catalog,
        } => {
            let listing = scx_catalog::list_with(catalog.as_deref())?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&listing)?)?;
            } else {
                match what {
                    ListWhat::Profiles => write!(out, "{}", render_profiles(&listing))?,
                    ListWhat::All => write!(out, "{}", render_all(&listing))?,
                }
                write!(out, "{}", render_current(&listing.current))?;
            }
        }
        Command::Get { json } => {
            let current = scx_catalog::current()?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&current)?)?;
            } else {
                write!(out, "{}", render_current(&current))?;
            }
        }
        Command::Stop => {
            scx_catalog::stop()?;
            writeln!(
                out,
                "scx.service stopped; the selected scheduler is kept for the next start"
            )?;
        }
        Command::Start { id: None } => {
            let name = scx_catalog::resume()?;
            writeln!(out, "scx.service started with {name}")?;
        }
        Command::Start { id: Some(id) } => {
            let started = scx_catalog::start(&id)?;
            match started.launch {
                Some((path, args)) => {
                    writeln!(out, "started {}", render_started(&started.id, &path, &args))?
                }
                None => writeln!(out, "default: scx.service stopped and disabled")?,
            }
        }
        Command::Run { sched, args } => {
            let started = scx_catalog::run(&sched, &args)?;
            let (path, args) = started.launch.expect("run always launches");
            writeln!(out, "running {path} {}", args.join(" "))?;
        }
        Command::Catalog(CatalogOp::Show { shipped }) => {
            write!(out, "{}", scx_catalog::admin::show(shipped)?)?;
        }
        Command::Catalog(CatalogOp::Save) => {
            let (catalog, _) = scx_catalog::admin::read_catalog(std::io::stdin().lock())?;
            scx_catalog::admin::save(&catalog)?;
            writeln!(
                out,
                "saved {} with {} profiles; a running profile whose command changed is \
started again with `start ID`",
                scx_catalog::catalog::ADMIN_PATH,
                catalog.profiles.len()
            )?;
        }
        Command::Catalog(CatalogOp::Reset) => {
            if scx_catalog::admin::reset()? {
                writeln!(
                    out,
                    "removed {}; the shipped catalog is in use",
                    scx_catalog::catalog::ADMIN_PATH
                )?;
            } else {
                writeln!(
                    out,
                    "no {}; the shipped catalog was already in use",
                    scx_catalog::catalog::ADMIN_PATH
                )?;
            }
        }
    }
    Ok(())
}

/// `scx_cosmos: /usr/bin/scx_cosmos`, or for a profile
/// `latency: /usr/bin/scx_eevdf --slice-us 1600`.
fn render_started(id: &str, path: &str, args: &[String]) -> String {
    let mut text = format!("{id}: {path}");
    for arg in args {
        text.push(' ');
        text.push_str(arg);
    }
    text
}

fn render_current(current: &Current) -> String {
    let mut text = String::new();
    let state = match current.scheduler.as_deref() {
        Some(DEFAULT_ID) => "default (kernel scheduler)".to_owned(),
        Some(name) => format!("{name} running"),
        None if current.attached() => "a scheduler is attached outside scx.service".to_owned(),
        None => "scx.service is active, nothing attached yet".to_owned(),
    };
    text.push_str(&format!("state: {state}\n"));
    match &current.running {
        Some(r) => text.push_str(&format!("running: {} {}\n", r.sched, r.args.join(" "))),
        None => text.push_str("running: nothing\n"),
    }
    // What the configuration says the unit runs, and whether that is
    // what runs now: one line, since the file and the next start are
    // the same thing unless an override is in effect. An environment
    // that did not resolve is unknown, not "nothing": `next` may be
    // what a partial read found. The last failed start is reported on
    // its own line below and not pinned on this configuration, which
    // may not be the one that failed.
    // Whether there will be a next start at boot goes on the same line,
    // since it is the first question after a switch and the unit's
    // `enabled` answers it: set by `start ID`, cleared by `start
    // default` or a hand `systemctl disable`.
    let boot = if current.unit.enabled {
        "starts at boot"
    } else if current.unit.enabled_runtime {
        "enabled until reboot only"
    } else {
        "not at boot"
    };
    match (&current.config_error, &current.next) {
        (Some(_), _) => text.push_str("configured: unknown\n"),
        (None, Some(next)) => {
            let what = format!("{} {}", next.sched, next.args.join(" "));
            let what = what.trim_end();
            // The kernel's word as well as the unit's: the process
            // exists before its scheduler is attached.
            let name = scx_catalog::catalog::sched_name(&next.sched);
            let running = current.scheduler.as_deref() == Some(name.as_str())
                && current
                    .running
                    .as_ref()
                    .is_some_and(|r| r.sched == name && r.args == next.args);
            let note = if next.overridden {
                "SCX_*_OVERRIDE in effect"
            } else if running {
                "running"
            } else {
                "not running"
            };
            text.push_str(&format!("configured: {what} ({note}, {boot})\n"));
        }
        (None, None) if current.unit.enabled || current.unit.enabled_runtime => {
            text.push_str(&format!(
                "configured: nothing (scx.service {boot}, nothing to run)\n"
            ));
        }
        (None, None) => text.push_str(&format!("configured: nothing ({boot})\n")),
    }
    match &current.kernel {
        Some(k) => text.push_str(&format!(
            "kernel: {} {}\n",
            k.state,
            k.ops.as_deref().unwrap_or("(nothing attached)")
        )),
        None => text.push_str("kernel: no sched_ext\n"),
    }
    if let Some(f) = &current.failure {
        text.push_str(&format!(
            "last start failed ({}): {}\n",
            f.status, f.message
        ));
    }
    if let Some(err) = &current.config_error {
        text.push_str(&format!("warning: {err}\n"));
    }
    text
}

/// The name a running scheduler is marked by in the lists: the entry
/// whose scheduler runs, or `default` while the kernel's own does.
fn running_name(current: &Current) -> Option<&str> {
    current.scheduler.as_deref()
}

/// Whether the profile's command is what runs: its scheduler, by the
/// kernel's word, with exactly its options. The unit's file holds the
/// command and not the id, so this is how a profile is told from the
/// others on the same scheduler; of two profiles with one command, both
/// are marked. `default` has no process to compare, it is the kernel's
/// scheduler running and nothing attached.
fn pick_running(pick: &scx_catalog::Pick, current: &Current) -> bool {
    if pick.id == DEFAULT_ID {
        return running_name(current) == Some(DEFAULT_ID);
    }
    let sched = pick.sched.as_deref().unwrap_or(&pick.id);
    running_name(current) == Some(sched)
        && current
            .running
            .as_ref()
            .is_some_and(|r| r.args == pick.args)
}

fn render_profiles(listing: &Listing) -> String {
    let mut text = String::new();
    for pick in &listing.profiles {
        let mark = if pick_running(pick, &listing.current) {
            '*'
        } else if pick.available {
            ' '
        } else {
            '-'
        };
        let command = match &pick.sched {
            Some(sched) => format!("{sched} {}", pick.args.join(" ")),
            None => String::new(),
        };
        text.push_str(&format!(
            "{mark} {:<14} {:<10} {}{}\n",
            pick.id,
            pick.label,
            pick.description,
            if command.is_empty() {
                command
            } else {
                format!(" [{}]", command.trim_end())
            }
        ));
    }
    text.push_str(&format!(
        "\n* running, - not installed; catalog from {}{}\n",
        listing.source.display(),
        if listing.customized {
            " (administrator's)"
        } else {
            ""
        }
    ));
    text
}

fn render_all(listing: &Listing) -> String {
    let mut text = String::new();
    let running = running_name(&listing.current);
    if listing.all.is_empty() {
        text.push_str("  no scheduler in systemd's default search path\n");
    }
    for sched in &listing.all {
        let mark = if Some(sched.name.as_str()) == running {
            '*'
        } else {
            ' '
        };
        let category = sched
            .category
            .as_ref()
            .and_then(|id| listing.categories.iter().find(|c| &c.id == id))
            .map_or("", |c| c.label.as_str());
        text.push_str(&format!(
            "{mark} {:<20} {:<13} {:<16} {}\n",
            sched.name,
            match sched.tier {
                Tier::Stable => "stable",
                Tier::Experimental => "experimental",
                Tier::Unknown => "unknown",
            },
            category,
            sched.path.display()
        ));
    }
    text.push_str(&format!(
        "\n* running; stable schedulers first, by category, then the experimental ones, then \
those the catalog does not name, each by name; the catalog from {} hides schedulers that need \
a configuration of their own, which `run` or a profile starts\n",
        listing.source.display()
    ));
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Command> {
        parse(&args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    }

    fn is_usage(result: Result<Command>) -> bool {
        result.is_err_and(|err| err.downcast_ref::<Usage>().is_some())
    }

    #[test]
    fn reads_and_help_parse() {
        let list = |what, json| Command::List {
            what,
            json,
            catalog: None,
        };
        assert_eq!(p(&["list"]).unwrap(), list(ListWhat::Profiles, false));
        assert_eq!(
            p(&["list", "--json"]).unwrap(),
            list(ListWhat::Profiles, true)
        );
        assert_eq!(
            p(&["list", "profiles"]).unwrap(),
            list(ListWhat::Profiles, false)
        );
        assert_eq!(
            p(&["list", "all", "--json"]).unwrap(),
            list(ListWhat::All, true)
        );
        assert!(is_usage(p(&["list", "recommended"])));
        assert!(is_usage(p(&["list", "all", "x"])));
        assert_eq!(
            p(&[
                "list",
                "all",
                "--catalog",
                "./services/catalog.json",
                "--json"
            ])
            .unwrap(),
            Command::List {
                what: ListWhat::All,
                json: true,
                catalog: Some("./services/catalog.json".into()),
            }
        );
        assert_eq!(
            p(&["list", "--json", "--catalog", "c.json"]).unwrap(),
            Command::List {
                what: ListWhat::Profiles,
                json: true,
                catalog: Some("c.json".into()),
            }
        );
        assert!(is_usage(p(&["list", "--catalog"])));
        assert!(is_usage(p(&["list", "--catalog", ""])));
        assert!(is_usage(p(&["list", "--json", "--json"])));
        assert!(is_usage(p(&["list", "--catalog", "a", "--catalog", "b"])));
        // Only `list` takes a catalog: the privileged commands consult
        // the installed one, and the policy covers what that one lists.
        assert!(is_usage(p(&["get", "--catalog", "c.json"])));
        assert!(is_usage(p(&["start", "--catalog", "c.json"])));
        assert!(is_usage(p(&["start", "scx_cosmos", "--catalog", "c.json"])));
        assert_eq!(p(&["get", "--json"]).unwrap(), Command::Get { json: true });
        assert_eq!(p(&["stop"]).unwrap(), Command::Stop);
        assert!(is_usage(p(&["stop", "now"])));
        assert_eq!(p(&["--help"]).unwrap(), Command::Help);
        assert_eq!(p(&["-V"]).unwrap(), Command::Version);
        assert!(is_usage(p(&[])));
        assert!(is_usage(p(&["list", "--jsonx"])));
        assert!(is_usage(p(&["get", "--json", "x"])));
        assert!(is_usage(p(&["status"])));
        assert!(is_usage(p(&["apply", "gaming"])));
    }

    #[test]
    fn start_takes_default_one_scheduler_name_or_one_profile_id() {
        // A profile id parses; whether the catalog has it is the
        // start's business, not the parser's.
        assert_eq!(
            p(&["start", "latency"]).unwrap(),
            Command::Start {
                id: Some("latency".into())
            }
        );
        assert_eq!(
            render_started(
                "latency",
                "/usr/bin/scx_eevdf",
                &["--slice-us".into(), "1600".into()]
            ),
            "latency: /usr/bin/scx_eevdf --slice-us 1600"
        );
        assert_eq!(
            render_started("scx_cosmos", "/usr/bin/scx_cosmos", &[]),
            "scx_cosmos: /usr/bin/scx_cosmos"
        );
        assert_eq!(p(&["start"]).unwrap(), Command::Start { id: None });
        assert_eq!(
            p(&["start", "scx_cosmos"]).unwrap(),
            Command::Start {
                id: Some("scx_cosmos".into())
            }
        );
        assert_eq!(
            p(&["start", "default"]).unwrap(),
            Command::Start {
                id: Some("default".into())
            }
        );
        assert!(is_usage(p(&["start", "scx_cosmos", "scx_lavd"])));
        assert!(is_usage(p(&["start", "scx_lavd", "--performance"])));
        assert!(is_usage(p(&["start", "--json"])));
        assert!(is_usage(p(&["start", "Cosmos"])));
        assert!(is_usage(p(&["start", "/usr/bin/scx_cosmos"])));
        assert!(is_usage(p(&["start", "../etc"])));
        assert!(is_usage(p(&["start", "a b"])));
        assert!(is_usage(p(&["start", ""])));
    }

    /// `save` reads standard input and refuses any argument, so that
    /// nothing on a `pkexec scxcli catalog ...` command line names a
    /// file for root to open.
    #[test]
    fn catalog_takes_show_save_or_reset_and_save_takes_no_path() {
        assert_eq!(
            p(&["catalog", "show"]).unwrap(),
            Command::Catalog(CatalogOp::Show { shipped: false })
        );
        assert_eq!(
            p(&["catalog", "show", "--shipped"]).unwrap(),
            Command::Catalog(CatalogOp::Show { shipped: true })
        );
        assert_eq!(
            p(&["catalog", "save"]).unwrap(),
            Command::Catalog(CatalogOp::Save)
        );
        assert_eq!(
            p(&["catalog", "reset"]).unwrap(),
            Command::Catalog(CatalogOp::Reset)
        );
        assert!(is_usage(p(&["catalog"])));
        assert!(is_usage(p(&["catalog", "save", "/tmp/x.json"])));
        assert!(is_usage(p(&["catalog", "save", "-"])));
        assert!(is_usage(p(&["catalog", "reset", "--force"])));
        assert!(is_usage(p(&["catalog", "show", "--json"])));
        assert!(is_usage(p(&["catalog", "edit"])));
    }

    #[test]
    fn run_validates_the_scheduler_and_every_option() {
        assert_eq!(
            p(&["run", "scx_lavd", "--performance", "-s", "500"]).unwrap(),
            Command::Run {
                sched: "scx_lavd".into(),
                args: vec!["--performance".into(), "-s".into(), "500".into()]
            }
        );
        assert_eq!(
            p(&["run", "/usr/bin/scx_lavd"]).unwrap(),
            Command::Run {
                sched: "/usr/bin/scx_lavd".into(),
                args: Vec::new()
            }
        );
        assert!(is_usage(p(&["run"])));
        assert!(is_usage(p(&["run", "lavd"])));
        assert!(is_usage(p(&["run", "/tmp/scx_lavd"])));
        assert!(is_usage(p(&["run", "scx_lavd", "-s 500"])));
        assert!(is_usage(p(&["run", "scx_lavd", "$(id)"])));
        assert!(is_usage(p(&["run", "scx_lavd", "--name=it's"])));
    }

    /// The running mark goes to the profile whose command runs, not
    /// to every profile on that scheduler, and a custom profile shows
    /// its command.
    #[test]
    fn the_profiles_list_marks_the_profile_whose_command_runs() {
        let json = r#"{"version":3,"source":"/etc/scx/catalog.json","customized":true,
            "profiles":[
                {"id":"default","label":"Default","available":true},
                {"id":"scx_eevdf","label":"EEVDF","path":"/usr/bin/scx_eevdf",
                 "available":true},
                {"id":"latency","label":"Low latency","sched":"scx_eevdf",
                 "args":["--slice-us","1600"],"path":"/usr/bin/scx_eevdf",
                 "available":true}
            ],
            "categories":[{"id":"general","label":"General"}],
            "all":[{"name":"scx_eevdf","path":"/usr/bin/scx_eevdf",
                    "tier":"stable","category":"general"}],
            "current":{"version":3,"scheduler":"scx_eevdf",
              "unit":{"active":true,"enabled":true},
              "running":{"sched":"scx_eevdf","args":["--slice-us","1600"]},
              "next":{"sched":"/usr/bin/scx_eevdf","args":["--slice-us","1600"],
                      "override":false},
              "kernel":{"state":"enabled","ops":"eevdf"},"failure":null}}"#;
        let listing: Listing = serde_json::from_str(json).unwrap();
        let text = render_profiles(&listing);
        assert!(text.contains("* latency"), "{text}");
        assert!(text.contains("  scx_eevdf"), "{text}");
        assert!(text.contains("  default"), "{text}");
        assert!(text.contains("[scx_eevdf --slice-us 1600]"), "{text}");
        let all = render_all(&listing);
        assert!(all.contains("General"), "{all}");

        // `default` runs with no process to compare: the kernel's own
        // scheduler, `running` null. It keeps its mark, and no profile
        // has one.
        let mut stopped = listing.clone();
        stopped.current.scheduler = Some(DEFAULT_ID.into());
        stopped.current.running = None;
        stopped.current.unit.active = false;
        let text = render_profiles(&stopped);
        assert!(text.contains("* default"), "{text}");
        assert!(
            !text.contains("* latency") && !text.contains("* scx_eevdf"),
            "{text}"
        );
    }

    #[test]
    fn text_output_names_the_state() {
        let json = r#"{"version":2,"scheduler":"default",
            "unit":{"active":false,"enabled":true},"running":null,
            "next":{"sched":"/usr/bin/scx_cosmos","args":[],"override":false},
            "kernel":{"state":"disabled","ops":null},
            "failure":{"message":"boom","status":"exit-code/1"}}"#;
        let current: Current = serde_json::from_str(json).unwrap();
        let text = render_current(&current);
        assert!(text.contains("state: default (kernel scheduler)\n"));
        // The failure is the unit's last run, not necessarily this
        // configuration's: it gets its own line and no verdict here.
        assert!(text.contains("configured: /usr/bin/scx_cosmos (not running, starts at boot)\n"));
        assert!(!text.contains("failed to start"));
        assert!(text.contains("last start failed (exit-code/1): boom"));

        // An environment that did not resolve is unknown, even when a
        // partial read produced a `next`.
        let json = r#"{"version":2,"scheduler":"default",
            "unit":{"active":false,"enabled":true},"running":null,
            "next":{"sched":"/usr/bin/scx_cosmos","args":[],"override":false},
            "kernel":{"state":"disabled","ops":null},"failure":null,
            "config_error":"/etc/scx/local is unreadable"}"#;
        let current: Current = serde_json::from_str(json).unwrap();
        let text = render_current(&current);
        assert!(text.contains("configured: unknown\n"), "{text}");
        assert!(!text.contains("configured: /usr/bin"));
        assert!(text.contains("warning: /etc/scx/local is unreadable"));

        let json = r#"{"version":2,"scheduler":"scx_cosmos",
            "unit":{"active":true,"enabled":true},
            "running":{"sched":"scx_cosmos","args":[]},
            "next":{"sched":"/usr/bin/scx_cosmos","args":[],"override":false},
            "kernel":{"state":"enabled","ops":"cosmos"},"failure":null}"#;
        let current: Current = serde_json::from_str(json).unwrap();
        assert!(
            render_current(&current)
                .contains("configured: /usr/bin/scx_cosmos (running, starts at boot)\n")
        );
        // `enable --runtime`: enabled until the reboot, and said so.
        let json = r#"{"version":2,"scheduler":"scx_cosmos",
            "unit":{"active":true,"enabled":false,"enabled_runtime":true},
            "running":{"sched":"scx_cosmos","args":[]},
            "next":{"sched":"/usr/bin/scx_cosmos","args":[],"override":false},
            "kernel":{"state":"enabled","ops":"cosmos"},"failure":null}"#;
        let current: Current = serde_json::from_str(json).unwrap();
        assert!(
            render_current(&current)
                .contains("configured: /usr/bin/scx_cosmos (running, enabled until reboot only)\n")
        );
        // Running now, but disabled by hand: it will not come back.
        let json = r#"{"version":2,"scheduler":"scx_cosmos",
            "unit":{"active":true,"enabled":false},
            "running":{"sched":"scx_cosmos","args":[]},
            "next":{"sched":"/usr/bin/scx_cosmos","args":[],"override":false},
            "kernel":{"state":"enabled","ops":"cosmos"},"failure":null}"#;
        let current: Current = serde_json::from_str(json).unwrap();
        assert!(
            render_current(&current)
                .contains("configured: /usr/bin/scx_cosmos (running, not at boot)\n")
        );
        // The unit's process is up but the kernel has nothing attached
        // yet: not running, whatever the process says.
        let json = r#"{"version":2,"scheduler":null,
            "unit":{"active":true,"enabled":true},
            "running":{"sched":"scx_cosmos","args":[]},
            "next":{"sched":"/usr/bin/scx_cosmos","args":[],"override":false},
            "kernel":{"state":"disabled","ops":null},"failure":null}"#;
        let current: Current = serde_json::from_str(json).unwrap();
        assert!(
            render_current(&current)
                .contains("configured: /usr/bin/scx_cosmos (not running, starts at boot)\n")
        );

        let json = r#"{"version":2,"scheduler":null,
            "unit":{"active":false,"enabled":false},"running":null,"next":null,
            "kernel":{"state":"enabled","ops":"rusty"},"failure":null}"#;
        let current: Current = serde_json::from_str(json).unwrap();
        let text = render_current(&current);
        assert!(text.contains("outside scx.service"));
        // After `start default`: nothing configured and no start at
        // boot; a cleared file under an enabled unit (a hand edit: the
        // unit starts at boot, runs nothing and exits) is called out.
        assert!(
            text.contains("configured: nothing (not at boot)\n"),
            "{text}"
        );
        let json = r#"{"version":2,"scheduler":"default",
            "unit":{"active":false,"enabled":true},"running":null,"next":null,
            "kernel":{"state":"disabled","ops":null},"failure":null}"#;
        let current: Current = serde_json::from_str(json).unwrap();
        assert!(
            render_current(&current)
                .contains("configured: nothing (scx.service starts at boot, nothing to run)\n")
        );
        // The same under a runtime enablement, and under an override:
        // never "at boot" for an enablement that the reboot removes.
        let json = r#"{"version":2,"scheduler":"default",
            "unit":{"active":false,"enabled":false,"enabled_runtime":true},
            "running":null,"next":null,
            "kernel":{"state":"disabled","ops":null},"failure":null}"#;
        let current: Current = serde_json::from_str(json).unwrap();
        let text = render_current(&current);
        assert!(
            text.contains(
                "configured: nothing (scx.service enabled until reboot only, nothing to run)\n"
            ),
            "{text}"
        );
        assert!(!text.contains("at boot"), "{text}");
        let json = r#"{"version":2,"scheduler":"scx_rburst",
            "unit":{"active":true,"enabled":false,"enabled_runtime":true},
            "running":{"sched":"scx_rburst","args":[]},
            "next":{"sched":"scx_rburst","args":[],"override":true},
            "kernel":{"state":"enabled","ops":"rburst"},"failure":null}"#;
        let current: Current = serde_json::from_str(json).unwrap();
        assert!(render_current(&current).contains(
            "configured: scx_rburst (SCX_*_OVERRIDE in effect, enabled until reboot only)\n"
        ));
    }
}
