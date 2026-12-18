// SPDX-License-Identifier: GPL-2.0

//! Versions 1 and 2 of the catalog file, read into the current form.
//! Each is checked by the rules of its version first, so that a file
//! that loaded before loads now and one that did not still does not.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::catalog::{Catalog, Category, DEFAULT_ID, FORMAT_VERSION, Profile, validate_name};

/// The one category a version 1 or 2 file's featured and stable
/// schedulers are read into: those files said stable and nothing more.
const STABLE_ID: &str = "stable";
const STABLE_LABEL: &str = "Stable";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Legacy {
    version: u32,
    recommended: Vec<Profile>,
    #[serde(default)]
    featured: Option<Vec<String>>,
    #[serde(default)]
    hidden: Vec<String>,
    #[serde(default)]
    stable: Vec<String>,
    #[serde(default)]
    experimental: Vec<String>,
}

pub(crate) fn parse(text: &str) -> Result<Catalog> {
    // The text is read twice: into the type, which is what refuses a
    // duplicate or unknown key, and into a plain value, which is what
    // still sees a key whose value the type reads as absent (`"args":
    // []`, `"sched": null`, `"featured": null`). The files are small;
    // the two readers each catch what the other cannot.
    let legacy: Legacy = serde_json::from_str(text).context("invalid catalog file")?;
    let raw: serde_json::Value = serde_json::from_str(text).context("invalid catalog file")?;
    if legacy.version == 1
        && let Some(key) = version_2_key(&raw)
    {
        bail!(
            "a version 1 catalog cannot have {key:?}: featured schedulers and custom \
profiles (sched, args) make a file version 2"
        );
    }
    legacy.validate()?;
    Ok(legacy.into_current())
}

/// The first version 2 key in a file's JSON, whatever its value.
fn version_2_key(raw: &serde_json::Value) -> Option<&'static str> {
    let obj = raw.as_object()?;
    if obj.contains_key("featured") {
        return Some("featured");
    }
    let entries = obj.get("recommended")?.as_array()?;
    for entry in entries.iter().filter_map(serde_json::Value::as_object) {
        for key in ["sched", "args"] {
            if entry.contains_key(key) {
                return Some(key);
            }
        }
    }
    None
}

impl Legacy {
    fn get(&self, id: &str) -> Option<&Profile> {
        self.recommended.iter().find(|r| r.id == id)
    }

    fn is_recommended(&self, name: &str) -> bool {
        self.get(name).is_some_and(|r| !r.is_custom())
    }

    /// The list as written, or, when the file has none, the schedulers
    /// of the plain profiles in their order, which is what version 1
    /// files meant.
    fn featured(&self) -> Vec<&str> {
        match &self.featured {
            Some(featured) => featured.iter().map(String::as_str).collect(),
            None => self
                .recommended
                .iter()
                .filter(|r| !r.is_custom())
                .filter_map(Profile::sched)
                .collect(),
        }
    }

    fn is_featured(&self, name: &str) -> bool {
        self.featured().contains(&name)
    }

    fn is_hidden(&self, name: &str) -> bool {
        self.hidden.iter().any(|h| h == name)
    }

    /// Whether the file holds anything version 1 did not have. On the
    /// values: [`parse`] checks the keys of the text, so that an empty
    /// or null one counts too.
    fn uses_version_2(&self) -> bool {
        self.featured.is_some()
            || self
                .recommended
                .iter()
                .any(|r| r.sched.is_some() || !r.args.is_empty())
    }

    fn validate(&self) -> Result<()> {
        if self.version < 2 && self.uses_version_2() {
            bail!(
                "a version {} catalog cannot have featured schedulers or custom profiles \
(sched, args); make it version 2",
                self.version
            );
        }
        let Some(first) = self.recommended.first() else {
            bail!("the recommended list is empty");
        };
        if first.id != DEFAULT_ID {
            bail!(
                "the first recommended entry must be {DEFAULT_ID:?}, found {:?}",
                first.id
            );
        }
        for (idx, entry) in self.recommended.iter().enumerate() {
            crate::catalog::validate_entry(entry)
                .with_context(|| format!("recommended entry {} ({:?})", idx + 1, entry.id))?;
            if self.recommended[..idx].iter().any(|r| r.id == entry.id) {
                bail!("recommended entry {:?} appears more than once", entry.id);
            }
        }
        for (idx, name) in self.hidden.iter().enumerate() {
            validate_name(name).with_context(|| format!("hidden entry {}", idx + 1))?;
            if self.hidden[..idx].contains(name) {
                bail!("hidden entry {name:?} appears more than once");
            }
            if self.is_recommended(name) {
                bail!("{name:?} is both recommended and hidden");
            }
        }
        if let Some(featured) = &self.featured {
            for (idx, name) in featured.iter().enumerate() {
                validate_name(name).with_context(|| format!("featured entry {}", idx + 1))?;
                if featured[..idx].contains(name) {
                    bail!("featured entry {name:?} appears more than once");
                }
                if self.is_hidden(name) {
                    bail!("{name:?} is both featured and hidden");
                }
                if self.stable.contains(name) {
                    bail!("{name:?} is both featured and stable; featured counts as stable");
                }
            }
        } else if self.version >= 2 {
            // Version 1 files are read as they were, where a
            // recommended scheduler could be listed as stable too.
            for name in self.featured() {
                if self.stable.iter().any(|s| s == name) {
                    bail!(
                        "{name:?} is both recommended (so featured) and stable; featured \
counts as stable"
                    );
                }
            }
        }
        for (idx, name) in self.stable.iter().enumerate() {
            validate_name(name).with_context(|| format!("stable entry {}", idx + 1))?;
            if self.stable[..idx].contains(name) {
                bail!("stable entry {name:?} appears more than once");
            }
        }
        for (idx, name) in self.experimental.iter().enumerate() {
            validate_name(name).with_context(|| format!("experimental entry {}", idx + 1))?;
            if self.experimental[..idx].contains(name) {
                bail!("experimental entry {name:?} appears more than once");
            }
            if self.is_recommended(name) {
                bail!("{name:?} is both recommended and experimental");
            }
            if self.is_featured(name) {
                bail!("{name:?} is both featured and experimental");
            }
            if self.stable.contains(name) {
                bail!("{name:?} is both stable and experimental");
            }
        }
        Ok(())
    }

    /// The same file in the current form. Featured and stable become
    /// one category, by name: the order `featured` gave them ranked
    /// them, and the current form ranks nothing. A hidden scheduler
    /// stays hidden, and since hidden is a place of its own now, it
    /// leaves the stable and experimental lists that also named it.
    fn into_current(self) -> Catalog {
        let mut stable: Vec<String> = self
            .featured()
            .into_iter()
            .map(str::to_owned)
            .chain(self.stable.iter().cloned())
            .filter(|name| !self.is_hidden(name))
            .collect();
        stable.sort();
        stable.dedup();
        let stable = if stable.is_empty() {
            Vec::new()
        } else {
            vec![Category {
                id: STABLE_ID.to_owned(),
                label: STABLE_LABEL.to_owned(),
                description: String::new(),
                schedulers: stable,
            }]
        };
        let experimental = self
            .experimental
            .iter()
            .filter(|name| !self.is_hidden(name))
            .cloned()
            .collect();
        Catalog {
            version: FORMAT_VERSION,
            profiles: self.recommended,
            stable,
            experimental,
            hidden: self.hidden,
            descriptions: BTreeMap::new(),
            updated: BTreeMap::new(),
        }
    }
}
