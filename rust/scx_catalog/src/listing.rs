// SPDX-License-Identifier: GPL-2.0

//! `scxcli list --json`: the profiles and the installed schedulers,
//! resolved against the live system, with the current state.

use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::catalog::{ADMIN_PATH, Catalog, Loaded, Tier};
use crate::state::{Current, OUTPUT_VERSION};
use crate::systemd;

/// One profile, resolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pick {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub description: String,
    /// A custom profile's scheduler, by name. Absent on a plain
    /// profile, whose `id` is the scheduler, and on `default`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sched: Option<String>,
    /// The options `start ID` would launch the scheduler with: a
    /// custom profile's, and none for a plain profile. The command a
    /// profile stands for is `path` and `args`, which is what a client
    /// compares the running or selected command to; the id is not in
    /// the unit's file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// The executable the profile resolves to; absent for `default` and
    /// for a scheduler that is not installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    /// Whether the entry can be started here: `default` always, a
    /// scheduler when it is installed.
    pub available: bool,
}

/// A stable category, for the full list's headings. The schedulers in
/// it carry its id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heading {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub description: String,
}

/// One installed scheduler the catalog does not hide.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Installed {
    pub name: String,
    pub path: PathBuf,
    /// What the catalog says about it: `stable`, `experimental`, or
    /// `unknown` when it names the scheduler nowhere.
    pub tier: Tier,
    /// The id of its stable category; absent unless it is stable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// The catalog's line on it; empty when it has none.
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listing {
    pub version: u32,
    pub source: PathBuf,
    pub customized: bool,
    pub profiles: Vec<Pick>,
    /// The stable categories, in the catalog's order.
    pub categories: Vec<Heading>,
    /// Every `scx_*` scheduler installed in systemd's default search
    /// path that the catalog does not hide, in the order [`shown`]
    /// gives.
    pub all: Vec<Installed>,
    /// The unit's environment file that starting a scheduler writes,
    /// for clients to watch. Absent when the unit declares none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<PathBuf>,
    pub current: Current,
}

/// Builds the profiles from the catalog and the scan. A custom profile
/// resolves its scheduler like a plain one does, hidden or not, so
/// `available` and `path` say the same thing for both.
pub fn picks(catalog: &Catalog, installed: &[(String, PathBuf)]) -> Vec<Pick> {
    catalog
        .profiles
        .iter()
        .map(|entry| {
            let path = entry.sched().and_then(|sched| {
                installed
                    .iter()
                    .find(|(name, _)| name == sched)
                    .map(|(_, path)| path.clone())
            });
            Pick {
                id: entry.id.clone(),
                label: entry.label.clone(),
                description: entry.description.clone(),
                sched: entry.sched.clone(),
                args: entry.args.clone(),
                available: entry.sched().is_none() || path.is_some(),
                path,
            }
        })
        .collect()
}

/// The stable categories, in the catalog's order.
pub fn headings(catalog: &Catalog) -> Vec<Heading> {
    catalog
        .stable
        .iter()
        .map(|c| Heading {
            id: c.id.clone(),
            label: c.label.clone(),
            description: c.description.clone(),
        })
        .collect()
}

/// The installed schedulers minus the hidden ones: the stable ones by
/// category, in the catalog's order of categories, then the
/// experimental ones, then the ones the catalog does not name, and by
/// name within each. The order of categories is the catalog's layout;
/// by name within each, so that no list in the file ranks one scheduler
/// above another.
pub fn shown(catalog: &Catalog, installed: &[(String, PathBuf)]) -> Vec<Installed> {
    let mut shown: Vec<Installed> = installed
        .iter()
        .filter(|(name, _)| !catalog.is_hidden(name))
        .map(|(name, path)| Installed {
            name: name.clone(),
            path: path.clone(),
            tier: catalog.tier(name),
            category: catalog.category(name).map(|c| c.id.clone()),
            description: catalog.description(name).unwrap_or_default().to_owned(),
        })
        .collect();
    // By tier, category and then name: the scan happens to come sorted,
    // but the order is this function's contract, not the scan's.
    shown.sort_by_cached_key(|s| {
        let category = catalog
            .stable
            .iter()
            .position(|c| s.category.as_ref() == Some(&c.id))
            .unwrap_or(usize::MAX);
        (s.tier, category, s.name.clone())
    });
    shown
}

/// The listing of the live system, with the installed catalog.
pub fn list() -> Result<Listing> {
    list_with(None)
}

/// The listing with the catalog at `catalog`, when given, instead of
/// the installed one: the same scan and the same state, classified by
/// that file. `customized` is then false, since the administrator's
/// override is not what is in use, and `source` names the file.
pub fn list_with(catalog: Option<&Path>) -> Result<Listing> {
    let mut loaded = match catalog {
        Some(path) => crate::catalog::load_file(path)?,
        None => crate::catalog::load()?,
    };
    if catalog.is_none()
        && loaded.source.as_path() == Path::new(ADMIN_PATH)
        && let Ok(shipped) = crate::catalog::load_shipped()
    {
        prefer_shipped_descriptions(&mut loaded.catalog, &shipped.catalog);
    }
    let mut listing = list_from(&loaded)?;
    if catalog.is_some() {
        listing.customized = false;
    }
    Ok(listing)
}

/// Each scheduler's description from the shipped catalog where it has
/// one, and from `catalog`, the administrator's override, only for a
/// scheduler the shipped catalog does not describe: an override saved
/// from `catalog show` keeps the descriptions of the day it was saved,
/// and a package update keeps only the shipped catalog's current.
fn prefer_shipped_descriptions(catalog: &mut Catalog, shipped: &Catalog) {
    catalog.descriptions.extend(shipped.descriptions.clone());
}

pub fn list_from(loaded: &Loaded) -> Result<Listing> {
    let dirs = systemd::system_binary_dirs()?;
    let config = systemd::unit_info()
        .ok()
        .and_then(|info| systemd::config_path(&info).ok());
    let current = crate::state::current()?;
    let installed = systemd::scan_dirs_with_paths(dirs);
    Ok(Listing {
        version: OUTPUT_VERSION,
        source: loaded.source.clone(),
        customized: crate::catalog::is_customized(),
        profiles: picks(&loaded.catalog, &installed),
        categories: headings(&loaded.catalog),
        all: shown(&loaded.catalog, &installed),
        config,
        current,
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn picks_and_shown_follow_the_catalog_and_the_scan() {
        let catalog = Catalog::parse(
            r#"{"version":1,"recommended":[
                {"id":"default","label":"Default"},
                {"id":"scx_eevdf","label":"EEVDF"},
                {"id":"scx_cosmos","label":"Cosmos"}
            ],"hidden":["scx_layered","scx_nitosis"],
            "stable":["scx_bpfland","scx_rusty","scx_layered"],
            "experimental":["scx_flow","scx_nitosis","scx_mlfq"]}"#,
        )
        .unwrap();
        let installed: Vec<(String, PathBuf)> = [
            "scx_bpfland",
            "scx_cosmos",
            "scx_eevdf",
            "scx_flow",
            "scx_layered",
            "scx_mlfq",
            "scx_nitosis",
            "scx_rake",
            "scx_rusty",
        ]
        .iter()
        .map(|n| ((*n).to_owned(), PathBuf::from(format!("/usr/bin/{n}"))))
        .collect();
        let picks = picks(&catalog, &installed);
        assert_eq!(
            picks
                .iter()
                .map(|p| (p.id.as_str(), p.available, p.path.is_some()))
                .collect::<Vec<_>>(),
            vec![
                ("default", true, false),
                ("scx_eevdf", true, true),
                ("scx_cosmos", true, true)
            ]
        );
        assert!(picks.iter().all(|p| p.sched.is_none() && p.args.is_empty()));
        // The stable ones by name, the plain profiles' schedulers among
        // them (eevdf after cosmos, although its profile comes first),
        // then the experimental ones by name, then what the catalog does
        // not name; hidden ones (layered, and nitosis although
        // experimental too) not at all.
        let ordered = shown(&catalog, &installed);
        assert_eq!(
            ordered
                .iter()
                .map(|s| (s.name.as_str(), s.category.as_deref(), s.tier))
                .collect::<Vec<_>>(),
            vec![
                ("scx_bpfland", Some("stable"), Tier::Stable),
                ("scx_cosmos", Some("stable"), Tier::Stable),
                ("scx_eevdf", Some("stable"), Tier::Stable),
                ("scx_rusty", Some("stable"), Tier::Stable),
                ("scx_flow", None, Tier::Experimental),
                ("scx_mlfq", None, Tier::Experimental),
                ("scx_rake", None, Tier::Unknown),
            ]
        );
        // The order does not depend on the scan's: reversed input, same
        // output.
        let reversed: Vec<(String, PathBuf)> = installed.iter().rev().cloned().collect();
        assert_eq!(shown(&catalog, &reversed), ordered);
    }

    /// A version 2 file's featured order ranks nothing any more: its
    /// featured and stable schedulers are one category, listed by name,
    /// and the profiles order only the profiles.
    #[test]
    fn a_version_2_file_lists_its_stable_schedulers_by_name() {
        let catalog = Catalog::parse(
            r#"{"version":2,"recommended":[
                {"id":"default","label":"Default"},
                {"id":"scx_eevdf","label":"EEVDF"},
                {"id":"latency","label":"Low latency","sched":"scx_eevdf",
                 "args":["--slice-us","1600"]},
                {"id":"scx_rusty","label":"Rusty"}
            ],
            "featured":["scx_cosmos","scx_lavd","scx_eevdf"],
            "stable":["scx_rusty","scx_bpfland"],
            "experimental":["scx_flow"]}"#,
        )
        .unwrap();
        let installed: Vec<(String, PathBuf)> = [
            "scx_bpfland",
            "scx_cosmos",
            "scx_eevdf",
            "scx_flow",
            "scx_lavd",
            "scx_rusty",
        ]
        .iter()
        .map(|n| ((*n).to_owned(), PathBuf::from(format!("/usr/bin/{n}"))))
        .collect();
        assert_eq!(
            shown(&catalog, &installed)
                .iter()
                .map(|s| (s.name.as_str(), s.category.as_deref(), s.tier))
                .collect::<Vec<_>>(),
            vec![
                ("scx_bpfland", Some("stable"), Tier::Stable),
                ("scx_cosmos", Some("stable"), Tier::Stable),
                ("scx_eevdf", Some("stable"), Tier::Stable),
                ("scx_lavd", Some("stable"), Tier::Stable),
                ("scx_rusty", Some("stable"), Tier::Stable),
                ("scx_flow", None, Tier::Experimental),
            ]
        );
        // A plain profile's scheduler is still available through the
        // profile, whatever its place in the full list, and a custom
        // profile carries its command: the resolved scheduler and the
        // options, which is what a client matches the unit's state to.
        let picks = picks(&catalog, &installed);
        assert_eq!(picks.len(), 4);
        assert!(picks.iter().all(|p| p.available));
        let latency = &picks[2];
        assert_eq!(
            (
                latency.id.as_str(),
                latency.sched.as_deref(),
                latency.path.as_deref(),
                latency.args.as_slice()
            ),
            (
                "latency",
                Some("scx_eevdf"),
                Some(Path::new("/usr/bin/scx_eevdf")),
                ["--slice-us".to_owned(), "1600".to_owned()].as_slice()
            )
        );
        // The JSON carries the command and the mark; a plain profile
        // writes neither key.
        let json = serde_json::to_value(&picks).unwrap();
        assert_eq!(json[2]["sched"], "scx_eevdf");
        assert_eq!(json[2]["args"][1], "1600");
        assert!(json[1].get("sched").is_none() && json[1].get("args").is_none());
    }

    /// The stable ones by category, in the catalog's order of
    /// categories, and by name within each, whatever order the file and
    /// the profiles give them in; then the experimental ones by name,
    /// then what the catalog does not name; hidden ones not at all, a
    /// custom profile on one resolving it all the same. Each carries
    /// what the catalog says of it, and what it does not say stays out
    /// of the JSON.
    #[test]
    fn the_full_list_goes_by_category_then_by_name() {
        let catalog = Catalog::parse(
            r#"{"version":3,"profiles":[
                {"id":"default","label":"Default"},
                {"id":"scx_eevdf","label":"EEVDF"},
                {"id":"server-layered","label":"Server","sched":"scx_layered",
                 "args":["--run-example"]}
            ],"stable":[
                {"id":"server","label":"Server","schedulers":["scx_rusty"]},
                {"id":"general","label":"General",
                 "schedulers":["scx_eevdf","scx_cosmos","scx_bpfland"]}
            ],
            "experimental":["scx_flow","scx_mlfq"],
            "hidden":["scx_layered","scx_nitosis"],
            "descriptions":{"scx_bpfland":"Prioritizes interactive tasks."}}"#,
        )
        .unwrap();
        let installed: Vec<(String, PathBuf)> = [
            "scx_bpfland",
            "scx_cosmos",
            "scx_eevdf",
            "scx_flow",
            "scx_layered",
            "scx_mlfq",
            "scx_nitosis",
            "scx_rake",
            "scx_rusty",
        ]
        .iter()
        .map(|n| ((*n).to_owned(), PathBuf::from(format!("/usr/bin/{n}"))))
        .collect();
        let all = shown(&catalog, &installed);
        assert_eq!(
            all.iter()
                .map(|s| (s.name.as_str(), s.category.as_deref(), s.tier))
                .collect::<Vec<_>>(),
            vec![
                ("scx_rusty", Some("server"), Tier::Stable),
                ("scx_bpfland", Some("general"), Tier::Stable),
                ("scx_cosmos", Some("general"), Tier::Stable),
                ("scx_eevdf", Some("general"), Tier::Stable),
                ("scx_flow", None, Tier::Experimental),
                ("scx_mlfq", None, Tier::Experimental),
                ("scx_rake", None, Tier::Unknown),
            ]
        );
        assert_eq!(
            headings(&catalog)
                .iter()
                .map(|h| h.id.as_str())
                .collect::<Vec<_>>(),
            ["server", "general"]
        );
        assert_eq!(
            picks(&catalog, &installed)
                .iter()
                .map(|p| (p.id.as_str(), p.path.as_deref()))
                .collect::<Vec<_>>(),
            [
                ("default", None),
                ("scx_eevdf", Some(Path::new("/usr/bin/scx_eevdf"))),
                ("server-layered", Some(Path::new("/usr/bin/scx_layered"))),
            ]
        );
        assert_eq!(all[1].description, "Prioritizes interactive tasks.");
        assert_eq!(all[3].description, "");
        let json = serde_json::to_value(&all).unwrap();
        assert!(json[4].get("category").is_none());
        let reversed: Vec<(String, PathBuf)> = installed.iter().rev().cloned().collect();
        assert_eq!(shown(&catalog, &reversed), all);
    }

    /// An override saved from `catalog show` keeps the descriptions of
    /// the day it was saved: the shipped catalog's replace them, and the
    /// override's own stay only for a scheduler the shipped catalog does
    /// not describe.
    #[test]
    fn an_override_takes_its_descriptions_from_the_shipped_catalog() {
        let shipped = Catalog::parse(
            r#"{"version":3,"profiles":[{"id":"default","label":"Default"}],
            "experimental":["scx_bpfland","scx_flow"],
            "descriptions":{"scx_bpfland":"Prioritizes interactive tasks.",
                            "scx_flow":"Orders tasks by budget."}}"#,
        )
        .unwrap();
        let mut over = Catalog::parse(
            r#"{"version":3,"profiles":[{"id":"default","label":"Default"}],
            "experimental":["scx_bpfland","scx_mine"],
            "descriptions":{"scx_bpfland":"Its line when the override was saved.",
                            "scx_mine":"The administrator's own."}}"#,
        )
        .unwrap();
        prefer_shipped_descriptions(&mut over, &shipped);
        assert_eq!(
            over.description("scx_bpfland"),
            Some("Prioritizes interactive tasks.")
        );
        assert_eq!(
            over.description("scx_mine"),
            Some("The administrator's own.")
        );
    }
}
