// SPDX-License-Identifier: GPL-2.0

//! The catalog file: the profiles a user starts with one command, the
//! stable schedulers by what they are for, the experimental ones, the
//! ones it hides, and where the file lives. See `services/CATALOG.md`
//! for the contract.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Deserializer, Serialize};

use crate::files::{check_trusted, open_config};

/// The newest file format version this crate reads and the one it
/// writes. Versions 1 and 2 still load, read into this version's form;
/// see [`Catalog::parse`].
pub const FORMAT_VERSION: u32 = 3;
/// The oldest version that loads.
pub const OLDEST_VERSION: u32 = 1;

/// The most options a custom profile may carry.
pub const MAX_PROFILE_ARGS: usize = 32;

/// The administrator's override, used whole when present.
pub const ADMIN_PATH: &str = "/etc/scx/catalog.json";
/// The catalog scx ships.
pub const SHIPPED_PATH: &str = "/usr/share/scx/catalog.json";

/// The id of the entry that means "the kernel's own scheduler": no
/// sched_ext scheduler runs.
pub const DEFAULT_ID: &str = "default";

/// One profile: what a user picks and `start ID` starts without a
/// password.
///
/// A plain profile has no `sched`: its `id` is `default` or a
/// scheduler name, and it starts that scheduler with its own defaults.
/// A custom profile names its scheduler in `sched` and the options in
/// `args`, under an id of its own; only the administrator's catalog
/// may hold one, since the options then run as root on a user's say-so.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub description: String,
    /// The scheduler of a custom profile, by name. Absent on a plain
    /// profile, whose `id` is the scheduler.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sched: Option<String>,
    /// The options of a custom profile. Empty on a plain profile.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
}

impl Profile {
    /// The scheduler this profile starts, or `None` for `default`.
    pub fn sched(&self) -> Option<&str> {
        match &self.sched {
            Some(sched) => Some(sched),
            None => (self.id != DEFAULT_ID).then_some(self.id.as_str()),
        }
    }

    /// Whether this is a custom profile: a scheduler with options
    /// under an id of its own.
    pub fn is_custom(&self) -> bool {
        self.sched.is_some()
    }
}

/// A group of stable schedulers, by what they are for: a heading in
/// the lists, not a ranking. The lists show the schedulers in it by
/// name, whatever order the file gives them in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Category {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub description: String,
    pub schedulers: Vec<String>,
}

/// The whole file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub version: u32,
    /// The profiles a user picks from, `default` first.
    pub profiles: Vec<Profile>,
    /// The schedulers the maintainers stand behind, in categories by
    /// what they are for. Said explicitly, never assumed from where a
    /// scheduler lives in the tree or how it got installed: a scheduler
    /// the catalog does not name is unknown to it.
    #[serde(default)]
    pub stable: Vec<Category>,
    /// Schedulers the catalog does not call stable and says so: the
    /// ones under `scheds/experimental`, and any other whose authors
    /// say it is not for production. Listed after the stable ones and
    /// marked, so that the full list says what a user is reaching for.
    #[serde(default)]
    pub experimental: Vec<String>,
    /// Schedulers no list shows: they do not start without a
    /// configuration of their own, which a custom profile or `run`
    /// gives them, so `start NAME` refuses them. A hidden scheduler is
    /// in no stable category and not in `experimental`.
    #[serde(default)]
    pub hidden: Vec<String>,
    /// One line on each scheduler, by name, for the lists.
    #[serde(default, deserialize_with = "unique_keys")]
    pub descriptions: BTreeMap<String, String>,
    /// The day each scheduler last changed, by name, `YYYY-MM-DD`.
    #[serde(default, deserialize_with = "unique_keys")]
    pub updated: BTreeMap<String, String>,
}

/// What the catalog says about an installed scheduler, for the full
/// list. The order is the list's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    /// In a stable category.
    Stable,
    /// Named in `experimental`.
    Experimental,
    /// Named nowhere: installed, but the catalog says nothing about it,
    /// and neither does the list.
    Unknown,
}

/// A loaded catalog and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded {
    pub catalog: Catalog,
    pub source: PathBuf,
}

impl Catalog {
    /// Parses and validates a file's text. A version 1 or 2 file is
    /// checked by the rules of its version and read into this one's
    /// form: its `recommended` entries are the profiles, its featured
    /// and stable schedulers one category, `stable`, and its hidden
    /// ones `hidden`. What such a file could not say (categories,
    /// descriptions, days) is absent, and the catalog is written back
    /// as this version.
    pub fn parse(text: &str) -> Result<Self> {
        // The version alone first, since it decides which form the rest
        // is read in. A key repeated here is refused like anywhere else.
        #[derive(Deserialize)]
        struct Version {
            version: u32,
        }
        let Version { version } = serde_json::from_str(text).context("invalid catalog file")?;
        if !(OLDEST_VERSION..=FORMAT_VERSION).contains(&version) {
            bail!(
                "catalog file version {version} is not supported (expected {OLDEST_VERSION} to \
{FORMAT_VERSION})"
            );
        }
        let catalog = if version < FORMAT_VERSION {
            crate::legacy::parse(text)?
        } else {
            serde_json::from_str(text).context("invalid catalog file")?
        };
        catalog.validate()?;
        Ok(catalog)
    }

    /// Serialises the catalog the way the shipped file is written.
    pub fn render(&self) -> Result<String> {
        let mut text = serde_json::to_string_pretty(self)?;
        text.push('\n');
        Ok(text)
    }

    pub fn get(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    /// Whether a plain profile names the scheduler, which then starts
    /// with its own defaults from the profiles as well.
    pub fn has_plain_profile(&self, name: &str) -> bool {
        self.get(name).is_some_and(|p| !p.is_custom())
    }

    /// Whether any profile, plain or custom, starts the scheduler.
    pub fn is_profiled(&self, name: &str) -> bool {
        self.profiles.iter().any(|p| p.sched() == Some(name))
    }

    /// Whether the catalog holds a custom profile, which only the
    /// administrator's file may.
    pub fn has_custom_profiles(&self) -> bool {
        self.profiles.iter().any(Profile::is_custom)
    }

    /// The stable category that holds the scheduler.
    pub fn category(&self, name: &str) -> Option<&Category> {
        self.stable
            .iter()
            .find(|c| c.schedulers.iter().any(|s| s == name))
    }

    pub fn tier(&self, name: &str) -> Tier {
        if self.category(name).is_some() {
            Tier::Stable
        } else if self.experimental.iter().any(|e| e == name) {
            Tier::Experimental
        } else {
            Tier::Unknown
        }
    }

    /// Whether the catalog hides the scheduler: no list shows it, and
    /// `start NAME` refuses it.
    pub fn is_hidden(&self, name: &str) -> bool {
        self.hidden.iter().any(|n| n == name)
    }

    pub fn description(&self, name: &str) -> Option<&str> {
        self.descriptions.get(name).map(String::as_str)
    }

    /// Whether a stable category, the experimental list or the hidden
    /// list names the scheduler.
    fn lists(&self, name: &str) -> bool {
        self.tier(name) != Tier::Unknown || self.is_hidden(name)
    }

    /// The rules of `services/CATALOG.md`, all of them, so that a file
    /// that passes here is one every tool accepts.
    pub fn validate(&self) -> Result<()> {
        if self.version != FORMAT_VERSION {
            bail!(
                "a catalog is written as version {FORMAT_VERSION}, this one says {}",
                self.version
            );
        }
        let Some(first) = self.profiles.first() else {
            bail!("the profiles list is empty");
        };
        if first.id != DEFAULT_ID {
            bail!(
                "the first profile must be {DEFAULT_ID:?}, found {:?}",
                first.id
            );
        }
        for (idx, profile) in self.profiles.iter().enumerate() {
            validate_entry(profile)
                .with_context(|| format!("profile {} ({:?})", idx + 1, profile.id))?;
            if self.profiles[..idx].iter().any(|p| p.id == profile.id) {
                bail!("profile {:?} appears more than once", profile.id);
            }
        }
        // A scheduler has one place at most: one stable category, the
        // experimental list, or the hidden one.
        for (idx, category) in self.stable.iter().enumerate() {
            validate_category(category)
                .with_context(|| format!("stable category {} ({:?})", idx + 1, category.id))?;
            if self.stable[..idx].iter().any(|c| c.id == category.id) {
                bail!("stable category {:?} appears more than once", category.id);
            }
            for name in &category.schedulers {
                if let Some(other) = self.stable[..idx]
                    .iter()
                    .find(|c| c.schedulers.contains(name))
                {
                    bail!("{name:?} is in both {:?} and {:?}", other.id, category.id);
                }
            }
        }
        for (idx, name) in self.experimental.iter().enumerate() {
            validate_name(name).with_context(|| format!("experimental entry {}", idx + 1))?;
            if self.experimental[..idx].contains(name) {
                bail!("experimental entry {name:?} appears more than once");
            }
            if self.category(name).is_some() {
                bail!("{name:?} is both stable and experimental");
            }
        }
        for (idx, name) in self.hidden.iter().enumerate() {
            validate_name(name).with_context(|| format!("hidden entry {}", idx + 1))?;
            if self.hidden[..idx].contains(name) {
                bail!("hidden entry {name:?} appears more than once");
            }
            if self.category(name).is_some() {
                bail!("{name:?} is both stable and hidden");
            }
            if self.experimental.contains(name) {
                bail!("{name:?} is both experimental and hidden");
            }
            // A custom profile may use a hidden scheduler: that is how
            // it gets the configuration it needs. A plain profile would
            // start it bare.
            if self.has_plain_profile(name) {
                bail!("{name:?} is both a plain profile and hidden");
            }
        }
        for (name, text) in &self.descriptions {
            self.check_listed("descriptions", name)?;
            validate_text(&format!("the description of {name}"), text, 1, 256)?;
        }
        for (name, day) in &self.updated {
            self.check_listed("updated", name)?;
            parse_day(day).with_context(|| format!("the updated day of {name}"))?;
        }
        Ok(())
    }

    fn check_listed(&self, key: &str, name: &str) -> Result<()> {
        validate_name(name).with_context(|| format!("{key} entry {name:?}"))?;
        if !self.lists(name) {
            bail!("{key} names {name:?}, which the catalog does not list");
        }
        Ok(())
    }
}

/// A calendar day as `(year, month, day)`, which orders as the
/// calendar does.
type Day = (u32, u32, u32);

/// A day as the file writes it: `YYYY-MM-DD`, one that exists.
fn parse_day(text: &str) -> Result<Day> {
    let digits = |field: &str, len: usize| {
        (field.len() == len && field.bytes().all(|b| b.is_ascii_digit()))
            .then(|| field.parse::<u32>().ok())
            .flatten()
    };
    let fields: Vec<&str> = text.split('-').collect();
    let day = match fields.as_slice() {
        [year, month, day] => digits(year, 4).zip(digits(month, 2)).zip(digits(day, 2)),
        _ => None,
    };
    let Some(((year, month), day)) = day else {
        bail!("invalid day {text:?}: YYYY-MM-DD");
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    if day == 0 || day > days {
        bail!("invalid day {text:?}: no such date");
    }
    Ok((year, month, day))
}

/// A map of names whose keys are unique: a key given twice is an
/// error, as a struct's field given twice is, never the last one
/// winning.
fn unique_keys<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<BTreeMap<String, String>, D::Error> {
    struct Unique;
    impl<'de> serde::de::Visitor<'de> for Unique {
        type Value = BTreeMap<String, String>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a map of scheduler names to strings")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, String>()? {
                if out.contains_key(&key) {
                    return Err(serde::de::Error::custom(format_args!(
                        "duplicate field `{key}`"
                    )));
                }
                out.insert(key, value);
            }
            Ok(out)
        }
    }
    deserializer.deserialize_map(Unique)
}

fn validate_category(category: &Category) -> Result<()> {
    validate_id("category id", &category.id)?;
    validate_text("label", &category.label, 1, 64)?;
    validate_text("description", &category.description, 0, 256)?;
    if category.schedulers.is_empty() {
        bail!("a category holds at least one scheduler");
    }
    for (idx, name) in category.schedulers.iter().enumerate() {
        validate_name(name).with_context(|| format!("scheduler {}", idx + 1))?;
        if category.schedulers[..idx].contains(name) {
            bail!("{name:?} appears more than once");
        }
    }
    Ok(())
}

pub(crate) fn validate_entry(entry: &Profile) -> Result<()> {
    match &entry.sched {
        None => {
            if entry.id != DEFAULT_ID {
                validate_name(&entry.id)?;
            }
            if !entry.args.is_empty() {
                bail!(
                    "a plain profile starts its scheduler with no options; a scheduler with \
options is a custom profile, with a sched and an id of its own"
                );
            }
        }
        Some(sched) => {
            validate_profile_id(&entry.id)?;
            validate_name(sched).context("sched")?;
            if entry.args.len() > MAX_PROFILE_ARGS {
                bail!(
                    "a profile takes at most {MAX_PROFILE_ARGS} options, this one has {}",
                    entry.args.len()
                );
            }
            for arg in &entry.args {
                validate_arg(arg)?;
            }
        }
    }
    validate_text("label", &entry.label, 1, 64)?;
    validate_text("description", &entry.description, 0, 256)
}

/// What `start ID` takes: `default`, a scheduler name, or a custom
/// profile's id. The two namespaces do not overlap (a profile id never
/// starts with `scx_`), so this is a syntax check for the parser; which
/// one it is, and whether the catalog has it, is decided at the start.
pub fn validate_start_id(id: &str) -> Result<()> {
    if id == DEFAULT_ID || validate_name(id).is_ok() {
        return Ok(());
    }
    validate_profile_id(id)
        .with_context(|| format!("{id:?} is neither a scheduler name (scx_*) nor a profile id"))
}

/// A custom profile's id: lowercase ASCII letters, digits, `-` and
/// `_`, starting with a letter or digit so that it is never taken for
/// an option, at most 64 characters, not `default`, and not an `scx_*`
/// name, so that `start ID` can never be read as a scheduler's name.
pub fn validate_profile_id(id: &str) -> Result<()> {
    validate_id("profile id", id)?;
    if id == DEFAULT_ID {
        bail!("a custom profile cannot be called {DEFAULT_ID:?}");
    }
    if id.starts_with("scx_") {
        bail!("a custom profile id cannot start with \"scx_\": that is a scheduler's name");
    }
    Ok(())
}

/// The id of a custom profile or a category: 1 to 64 lowercase ASCII
/// letters, digits, `-` and `_`, starting with a letter or digit.
fn validate_id(what: &str, id: &str) -> Result<()> {
    let ok = id.len() <= 64
        && id
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if !ok {
        bail!(
            "invalid {what} {id:?}: 1 to 64 lowercase ASCII letters, digits, '_' and '-', \
starting with a letter or digit"
        );
    }
    Ok(())
}

fn validate_text(what: &str, text: &str, min: usize, max: usize) -> Result<()> {
    let len = text.chars().count();
    if len < min || len > max {
        bail!("{what} must be {min} to {max} characters, has {len}");
    }
    if let Some(bad) = text.chars().find(|c| c.is_control()) {
        bail!("{what} contains the control character {bad:?}");
    }
    Ok(())
}

/// A bare `scx_*` name, as the catalog and `start` take it: the
/// executable is found in systemd's default search path, never named by
/// path.
pub fn validate_name(name: &str) -> Result<()> {
    if name.contains('/') {
        bail!("invalid scheduler {name:?}: a bare scx_* name, not a path");
    }
    validate_sched(name)
}

/// A bare `scx_*` name, or an absolute path with such a basename, as
/// `run` takes it. Whether the path's directory is on systemd's search
/// path is checked when it is resolved, since that needs the live
/// system.
pub fn validate_sched(sched: &str) -> Result<()> {
    let name = if sched.starts_with('/') {
        if sched.ends_with('/') || sched.contains("//") {
            bail!("scheduler path {sched:?} must be plain, without a trailing or doubled '/'");
        }
        // systemd's compiled-in search path only ever holds these
        // trees. Whether the directory is on it is checked against the
        // live system when the scheduler is started; this rejects the
        // rest (`/tmp`, `/home`) without one.
        if !(sched.starts_with("/usr/")
            || sched.starts_with("/bin/")
            || sched.starts_with("/sbin/"))
        {
            bail!("scheduler path {sched:?} is not under /usr, /bin or /sbin");
        }
        let path = Path::new(sched);
        if path.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        }) {
            bail!("scheduler path {sched:?} must be plain, without '.' or '..'");
        }
        match path.file_name().and_then(|n| n.to_str()) {
            Some(name) if path.parent().is_some_and(|dir| dir != Path::new("/")) => name,
            _ => bail!("scheduler path {sched:?} has no directory and file name"),
        }
    } else {
        sched
    };
    let ok = name.starts_with("scx_")
        && name.len() > 4
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if !ok {
        bail!(
            "invalid scheduler {sched:?}: an scx_* name of ASCII letters, digits, '_' and '-', \
or an absolute path to one"
        );
    }
    Ok(())
}

/// 1 to 256 characters of ASCII letters, digits and `-_=.,:/+`.
pub fn validate_arg(arg: &str) -> Result<()> {
    let ok = (1..=256).contains(&arg.len())
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_=.,:/+".contains(c));
    if !ok {
        bail!("invalid option {arg:?}: 1 to 256 ASCII letters, digits and -_=.,:/+");
    }
    Ok(())
}

/// The basename of a scheduler given as a name or a path.
pub fn sched_name(value: &str) -> String {
    Path::new(value)
        .file_name()
        .map_or_else(|| value.to_owned(), |n| n.to_string_lossy().into_owned())
}

/// Where the catalog is read from: the first of the candidates that
/// exists.
pub fn candidates() -> [&'static Path; 2] {
    [Path::new(ADMIN_PATH), Path::new(SHIPPED_PATH)]
}

/// Loads the catalog in use: the administrator's file when present,
/// else the shipped one. A file that exists but does not validate is an
/// error, never silently skipped for the next candidate: using the
/// shipped catalog instead of the one the administrator wrote would
/// offer schedulers they chose to hide.
pub fn load() -> Result<Loaded> {
    // The administrator's catalog decides what `start` offers without
    // a password, so a copy that someone other than root could have
    // written is refused rather than used.
    load_checked(&candidates(), Some(Path::new(ADMIN_PATH)))
}

/// A catalog file named by the caller, for listing: a checkout's
/// `services/catalog.json`, say, or an override being drafted, to see
/// what it would show before it is installed. Read as is, without the
/// trust rules, custom profiles included, since nothing privileged
/// follows from it; `start` and `resume` always consult the installed
/// catalog.
pub fn load_file(path: &Path) -> Result<Loaded> {
    use std::io::Read;
    let mut text = String::new();
    fs::File::open(path)
        .and_then(|mut file| file.read_to_string(&mut text))
        .with_context(|| format!("cannot read {}", path.display()))?;
    let catalog =
        Catalog::parse(&text).with_context(|| format!("cannot load {}", path.display()))?;
    Ok(Loaded {
        catalog,
        source: path.to_path_buf(),
    })
}

/// The shipped catalog, ignoring any override.
pub fn load_shipped() -> Result<Loaded> {
    load_from(&[Path::new(SHIPPED_PATH)])
}

/// Whether an administrator's file is in use.
pub fn is_customized() -> bool {
    is_customized_at(Path::new(ADMIN_PATH))
}

/// Not `exists`, which follows symlinks: a dangling link, of the file
/// or of its directory, is still something the administrator put there.
fn is_customized_at(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
        || path
            .parent()
            .is_some_and(|dir| fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink()))
}

pub(crate) fn load_from(paths: &[&Path]) -> Result<Loaded> {
    load_checked(paths, None)
}

/// Loads the first of `paths` that exists. A path equal to `trusted`
/// must pass [`check_trusted`] on the handle it is read from. A file
/// that exists but cannot be read, parsed or trusted is an error, and
/// so is a symlink whose target is missing: never a fallback to the
/// next candidate.
fn load_checked(paths: &[&Path], trusted: Option<&Path>) -> Result<Loaded> {
    use std::io::Read;
    for path in paths {
        let strict = trusted == Some(*path);
        let Some(mut file) = open_config(path, strict)? else {
            continue;
        };
        if strict {
            check_trusted(path, &file)?;
        }
        let mut text = String::new();
        file.read_to_string(&mut text)
            .with_context(|| format!("cannot read {}", path.display()))?;
        let catalog =
            Catalog::parse(&text).with_context(|| format!("cannot load {}", path.display()))?;
        // Options in a profile run as root on any user's say-so, so
        // they come only from the file that nobody but root could have
        // written. The shipped catalog is option-free by contract.
        if !strict && catalog.has_custom_profiles() {
            bail!(
                "{} holds custom profiles (sched, args), which only {ADMIN_PATH} may",
                path.display()
            );
        }
        return Ok(Loaded {
            catalog,
            source: path.to_path_buf(),
        });
    }
    bail!(
        "no catalog file found (looked for {})",
        paths
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str) -> Profile {
        Profile {
            id: id.into(),
            label: id.into(),
            description: String::new(),
            sched: None,
            args: Vec::new(),
        }
    }

    fn profile(id: &str, sched: &str, args: &[&str]) -> Profile {
        Profile {
            sched: Some(sched.into()),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            ..entry(id)
        }
    }

    fn catalog(ids: &[&str], hidden: &[&str]) -> Catalog {
        Catalog {
            version: FORMAT_VERSION,
            profiles: ids.iter().map(|id| entry(id)).collect(),
            stable: Vec::new(),
            experimental: Vec::new(),
            hidden: hidden.iter().map(|s| (*s).to_owned()).collect(),
            descriptions: BTreeMap::new(),
            updated: BTreeMap::new(),
        }
    }

    fn with_profile(mut c: Catalog, p: Profile) -> Catalog {
        c.profiles.push(p);
        c
    }

    /// A custom profile is a scheduler with options under an id of its
    /// own; it may use a hidden scheduler, since that is how one gets
    /// its configuration, and several may share a scheduler.
    #[test]
    fn custom_profiles_name_a_scheduler_and_its_options() {
        let c = with_profile(
            with_profile(
                catalog(&["default", "scx_eevdf"], &["scx_layered"]),
                profile("latency", "scx_eevdf", &["--slice-us", "1600"]),
            ),
            profile(
                "gaming",
                "scx_layered",
                &["--config", "/etc/scx/gaming.json"],
            ),
        );
        c.validate().unwrap();
        let latency = c.get("latency").unwrap();
        assert!(latency.is_custom());
        assert_eq!(latency.sched(), Some("scx_eevdf"));
        assert_eq!(latency.args, ["--slice-us", "1600"]);
        assert!(c.has_custom_profiles());
        // A plain profile names its scheduler; `profiled` is any profile.
        assert!(c.has_plain_profile("scx_eevdf"));
        assert!(!c.has_plain_profile("scx_layered"));
        assert!(c.is_profiled("scx_layered"));
        assert!(!c.is_profiled("scx_cosmos"));
        // A profile says nothing about a scheduler's tier: that is the
        // stable categories' and the experimental list's to say.
        assert_eq!(c.tier("scx_eevdf"), Tier::Unknown);
        assert_eq!(c.tier("scx_layered"), Tier::Unknown);
        assert_eq!(Catalog::parse(&c.render().unwrap()).unwrap(), c);
        assert!(!catalog(&["default"], &[]).has_custom_profiles());
    }

    #[test]
    fn a_start_id_is_default_a_scheduler_name_or_a_profile_id() {
        for ok in ["default", "scx_cosmos", "latency", "low-latency"] {
            validate_start_id(ok).unwrap();
        }
        for bad in ["", "Cosmos", "/usr/bin/scx_cosmos", "a b", "../etc", "scx_"] {
            assert!(validate_start_id(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn profile_ids_are_lowercase_and_never_scheduler_names() {
        for ok in ["latency", "low-latency_2", "a", &"x".repeat(64)] {
            validate_profile_id(ok).unwrap();
        }
        for bad in [
            "",
            "default",
            "scx_eevdf",
            "scx_",
            "Latency",
            "low latency",
            "-v",
            "--json",
            "_x",
            "latency/1",
            "zażółć",
            &"x".repeat(65),
        ] {
            assert!(validate_profile_id(bad).is_err(), "{bad:?}");
        }
        let base = catalog(&["default"], &[]);
        for (what, p) in [
            ("scx_ id", profile("scx_latency", "scx_eevdf", &[])),
            ("default id", profile("default", "scx_eevdf", &[])),
            (
                "sched is a path",
                profile("latency", "/usr/bin/scx_eevdf", &[]),
            ),
            ("sched is not a scheduler", profile("latency", "eevdf", &[])),
            ("bad option", profile("latency", "scx_eevdf", &["a;b"])),
            (
                "too many options",
                profile("latency", "scx_eevdf", &["-v"; MAX_PROFILE_ARGS + 1]),
            ),
        ] {
            assert!(with_profile(base.clone(), p).validate().is_err(), "{what}");
        }
        with_profile(
            base.clone(),
            profile("latency", "scx_eevdf", &["-v"; MAX_PROFILE_ARGS]),
        )
        .validate()
        .unwrap();
        // A plain profile has no options; a profile id is unique among
        // every id, scheduler names included.
        let mut plain = entry("scx_eevdf");
        plain.args = vec!["-v".into()];
        let err = with_profile(base.clone(), plain).validate().unwrap_err();
        assert!(format!("{err:#}").contains("plain profile"), "{err:#}");
        let err = with_profile(
            with_profile(base, profile("latency", "scx_eevdf", &[])),
            profile("latency", "scx_lavd", &[]),
        )
        .validate()
        .unwrap_err();
        assert!(err.to_string().contains("more than once"));
    }

    #[test]
    fn featured_is_upstreams_list_and_counts_as_stable() {
        let c = Catalog::parse(
            r#"{"version":2,"recommended":[{"id":"default","label":"D"},
                {"id":"scx_cosmos","label":"Cosmos"}],
            "featured":["scx_lavd","scx_cosmos"],"hidden":["scx_layered"],
            "stable":["scx_bpfland"],"experimental":["scx_flow"]}"#,
        )
        .unwrap();
        // Featured and stable are read into one category, by name: the
        // order `featured` gave them ranked them, and the current form
        // ranks nothing.
        assert_eq!(
            c.stable,
            [Category {
                id: "stable".into(),
                label: "Stable".into(),
                description: String::new(),
                schedulers: vec!["scx_bpfland".into(), "scx_cosmos".into(), "scx_lavd".into()],
            }]
        );
        assert_eq!(c.tier("scx_lavd"), Tier::Stable);
        assert_eq!(c.tier("scx_bpfland"), Tier::Stable);
        // Written explicitly, the list is what it says: a plain
        // profile's scheduler left out of it is not featured, and its
        // tier is whatever the other lists say.
        let c2 = Catalog::parse(
            r#"{"version":2,"recommended":[{"id":"default","label":"D"},
                {"id":"scx_cosmos","label":"Cosmos"}],"featured":["scx_lavd"]}"#,
        )
        .unwrap();
        assert_eq!(c2.tier("scx_cosmos"), Tier::Unknown);
        // Names, unique, and in one tier list only.
        for (what, bad) in [
            ("not a name", r#""featured":["lavd"]"#),
            ("twice", r#""featured":["scx_lavd","scx_lavd"]"#),
            ("hidden", r#""featured":["scx_lavd"],"hidden":["scx_lavd"]"#),
            ("stable", r#""featured":["scx_lavd"],"stable":["scx_lavd"]"#),
            (
                "experimental",
                r#""featured":["scx_lavd"],"experimental":["scx_lavd"]"#,
            ),
        ] {
            let text =
                format!(r#"{{"version":2,"recommended":[{{"id":"default","label":"D"}}],{bad}}}"#);
            assert!(Catalog::parse(&text).is_err(), "{what}");
        }
        assert_eq!(Catalog::parse(&c.render().unwrap()).unwrap(), c);
    }

    /// With `featured` absent in a version 2 file, the derived list is
    /// held to the one-tier-list rule like a written one; a version 1
    /// file, where that overlap was the norm, is read as it was.
    #[test]
    fn a_derived_featured_list_is_held_to_the_same_rule_in_version_2() {
        let overlap = |version: u32| {
            format!(
                r#"{{"version":{version},"recommended":[{{"id":"default","label":"D"}},
                    {{"id":"scx_cosmos","label":"C"}}],"stable":["scx_cosmos"]}}"#
            )
        };
        let err = Catalog::parse(&overlap(2)).unwrap_err();
        assert!(format!("{err:#}").contains("featured"), "{err:#}");
        let v1 = Catalog::parse(&overlap(1)).unwrap();
        assert_eq!(v1.tier("scx_cosmos"), Tier::Stable);
        // The same under the written form, so the two agree.
        assert!(
            Catalog::parse(
                &overlap(2).replace(r#""stable""#, r#""featured":["scx_cosmos"],"stable""#)
            )
            .is_err()
        );
        Catalog::parse(&overlap(2).replace(r#"["scx_cosmos"]}"#, r#"["scx_bpfland"]}"#)).unwrap();
    }

    /// Version 1 files load, and what version 2 added makes a file
    /// version 2, so that an older tool reports an unsupported version
    /// rather than an unknown key.
    #[test]
    fn version_1_loads_and_cannot_use_what_is_new_in_2() {
        let v1 = Catalog::parse(
            r#"{"version":1,"recommended":[{"id":"default","label":"D"},
                {"id":"scx_cosmos","label":"C"}]}"#,
        )
        .unwrap();
        // Its plain profiles were its featured schedulers, so stable.
        assert_eq!(v1.tier("scx_cosmos"), Tier::Stable);
        for (what, bad) in [
            (
                "featured",
                r#"{"version":1,"recommended":[{"id":"default","label":"D"},
                    {"id":"scx_cosmos","label":"C"}],"featured":["scx_cosmos"]}"#,
            ),
            (
                "custom profile",
                r#"{"version":1,"recommended":[{"id":"default","label":"D"},
                    {"id":"latency","label":"L","sched":"scx_cosmos","args":["-v"]}]}"#,
            ),
        ] {
            let err = Catalog::parse(bad).unwrap_err();
            assert!(format!("{err:#}").contains("version 1"), "{what}: {err:#}");
        }
        let text = r#"{"version":1,"recommended":[{"id":"default","label":"D"}],
            "featured":["scx_cosmos"]}"#;
        assert!(Catalog::parse(text).is_err());
        assert!(Catalog::parse(&text.replace("\"version\":1", "\"version\":2")).is_ok());
        // The key is what makes the file version 2, whatever it holds:
        // an empty or null value would read as absent after
        // deserialisation, so the text is checked.
        for (key, bad) in [
            (
                "featured",
                r#"{"version":1,"recommended":[{"id":"default","label":"D"}],"featured":null}"#,
            ),
            (
                "args",
                r#"{"version":1,"recommended":[{"id":"default","label":"D","args":[]}]}"#,
            ),
            (
                "sched",
                r#"{"version":1,"recommended":[{"id":"default","label":"D","sched":null}]}"#,
            ),
        ] {
            let err = Catalog::parse(bad).unwrap_err();
            let msg = format!("{err:#}");
            assert!(
                msg.contains("version 1") && msg.contains(key),
                "{key}: {msg}"
            );
            // Under version 2 the same text is fine (null and [] are
            // absent and empty), except an entry can't be a custom
            // profile called default; the point is the version rule.
            let v2 = bad.replace("\"version\":1", "\"version\":2");
            assert!(Catalog::parse(&v2).is_ok(), "{key} under version 2");
        }
    }

    /// The catalog that 1.1.5 shipped, which is what an override copied
    /// from it holds: its profiles stay what it offered, its featured
    /// and stable schedulers are one category by name, and its hidden
    /// ones stay hidden, out of the other lists. Written back, it is a
    /// version 3 file.
    #[test]
    fn the_catalog_shipped_in_1_1_5_reads_in_this_form() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/catalog/valid/version-2-shipped.json");
        let catalog = Catalog::parse(&fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(catalog.version, FORMAT_VERSION);
        assert_eq!(
            catalog
                .profiles
                .iter()
                .map(|p| p.id.as_str())
                .collect::<Vec<_>>(),
            ["default", "scx_cosmos", "scx_lavd", "scx_eevdf", "scx_cake"]
        );
        assert_eq!(catalog.stable.len(), 1);
        assert_eq!(
            catalog.stable[0].schedulers,
            [
                "scx_beerland",
                "scx_bpfland",
                "scx_cake",
                "scx_cosmos",
                "scx_eevdf",
                "scx_flash",
                "scx_lavd",
                "scx_p2dq",
                "scx_pandemonium",
                "scx_rusty"
            ]
        );
        assert_eq!(
            catalog.hidden,
            ["scx_layered", "scx_mitosis", "scx_nitosis"]
        );
        assert_eq!(catalog.tier("scx_nitosis"), Tier::Unknown);
        assert!(catalog.descriptions.is_empty() && catalog.updated.is_empty());
        let text = catalog.render().unwrap();
        assert!(text.contains("\"version\": 3"), "{text}");
        assert_eq!(Catalog::parse(&text).unwrap(), catalog);
    }

    fn with_experimental(mut c: Catalog, names: &[&str]) -> Catalog {
        c.experimental = names.iter().map(|s| (*s).to_owned()).collect();
        c
    }

    fn with_stable(mut c: Catalog, names: &[&str]) -> Catalog {
        c.stable = vec![Category {
            id: "general".into(),
            label: "General".into(),
            description: String::new(),
            schedulers: names.iter().map(|s| (*s).to_owned()).collect(),
        }];
        c
    }

    /// The tier is what the catalog says, never a default: a scheduler
    /// named nowhere (one built from a branch and dropped into
    /// /usr/local/bin, say) is unknown, not stable.
    #[test]
    fn a_scheduler_the_catalog_does_not_name_is_unknown_not_stable() {
        let c = with_stable(
            with_experimental(catalog(&["default", "scx_cosmos"], &[]), &["scx_flow"]),
            &["scx_bpfland"],
        );
        c.validate().unwrap();
        assert_eq!(
            c.tier("scx_cosmos"),
            Tier::Unknown,
            "a profile is not a tier"
        );
        assert_eq!(c.tier("scx_bpfland"), Tier::Stable);
        assert_eq!(c.tier("scx_flow"), Tier::Experimental);
        assert_eq!(c.tier("scx_rake"), Tier::Unknown);
        assert_eq!(c.tier("scx_chaos"), Tier::Unknown);
        assert!(Tier::Stable < Tier::Experimental && Tier::Experimental < Tier::Unknown);
        // Stable entries are names and unique; one may not be
        // experimental too.
        assert!(
            with_stable(catalog(&["default"], &[]), &["bpfland"])
                .validate()
                .is_err()
        );
        let err = with_stable(catalog(&["default"], &[]), &["scx_bpfland", "scx_bpfland"])
            .validate()
            .unwrap_err();
        assert!(format!("{err:#}").contains("more than once"), "{err:#}");
        let err = with_stable(
            with_experimental(catalog(&["default"], &[]), &["scx_flow"]),
            &["scx_flow"],
        )
        .validate()
        .unwrap_err();
        assert!(err.to_string().contains("both stable and experimental"));
    }

    #[test]
    fn experimental_entries_are_names_unique_and_not_hidden() {
        let c = with_experimental(
            catalog(&["default", "scx_cosmos"], &["scx_nitosis"]),
            &["scx_flow"],
        );
        c.validate().unwrap();
        assert_eq!(c.tier("scx_flow"), Tier::Experimental);
        // A hidden scheduler has no other place, so it is not
        // experimental as well; a plain profile's may be, since a
        // profile is the catalog author's offer, not a tier.
        let err = with_experimental(catalog(&["default"], &["scx_nitosis"]), &["scx_nitosis"])
            .validate()
            .unwrap_err();
        assert!(
            err.to_string().contains("both experimental and hidden"),
            "{err:#}"
        );
        with_experimental(catalog(&["default", "scx_flow"], &[]), &["scx_flow"])
            .validate()
            .unwrap();
        for bad in ["default", "flow", "/usr/bin/scx_flow"] {
            assert!(
                with_experimental(catalog(&["default"], &[]), &[bad])
                    .validate()
                    .is_err(),
                "{bad:?}"
            );
        }
        let err = with_experimental(catalog(&["default"], &[]), &["scx_flow", "scx_flow"])
            .validate()
            .unwrap_err();
        assert!(err.to_string().contains("more than once"));
        // Round trip keeps the field; it may be left out.
        assert_eq!(Catalog::parse(&c.render().unwrap()).unwrap(), c);
    }

    #[test]
    fn a_valid_catalog_round_trips() {
        let c = catalog(&["default", "scx_cosmos", "scx_lavd"], &["scx_layered"]);
        let text = c.render().unwrap();
        assert_eq!(Catalog::parse(&text).unwrap(), c);
        assert_eq!(c.get("scx_lavd").unwrap().sched(), Some("scx_lavd"));
        assert_eq!(c.get("default").unwrap().sched(), None);
        assert!(c.has_plain_profile("scx_cosmos"));
        assert!(!c.has_plain_profile("scx_bpfland"));
        assert!(c.is_hidden("scx_layered"));
        assert!(!c.is_hidden("scx_cosmos"));
    }

    #[test]
    fn default_must_be_first() {
        let err = catalog(&["scx_lavd", "default"], &[])
            .validate()
            .unwrap_err();
        assert!(err.to_string().contains("first"));
        assert!(catalog(&[], &[]).validate().is_err());
        assert!(
            catalog(&["scx_lavd"], &[])
                .validate()
                .unwrap_err()
                .to_string()
                .contains("first")
        );
    }

    #[test]
    fn entries_are_scheduler_names_and_unique() {
        for bad in [
            "",
            "lavd",
            "scx_",
            "Gaming",
            "/usr/bin/scx_lavd",
            "scx_lavd x",
        ] {
            assert!(
                catalog(&["default", bad], &[]).validate().is_err(),
                "{bad:?}"
            );
        }
        catalog(&["default", "scx_lavd-git"], &[])
            .validate()
            .unwrap();
        let err = catalog(&["default", "scx_lavd", "scx_lavd"], &[])
            .validate()
            .unwrap_err();
        assert!(err.to_string().contains("more than once"));
        let err = catalog(&["default", "default"], &[])
            .validate()
            .unwrap_err();
        assert!(err.to_string().contains("more than once"));
    }

    #[test]
    fn hidden_entries_are_names_unique_and_not_recommended() {
        catalog(&["default"], &["scx_layered", "scx_mitosis"])
            .validate()
            .unwrap();
        for bad in ["default", "layered", "/usr/bin/scx_layered"] {
            assert!(catalog(&["default"], &[bad]).validate().is_err(), "{bad:?}");
        }
        let err = catalog(&["default"], &["scx_layered", "scx_layered"])
            .validate()
            .unwrap_err();
        assert!(err.to_string().contains("more than once"));
        let err = catalog(&["default", "scx_lavd"], &["scx_lavd"])
            .validate()
            .unwrap_err();
        assert!(err.to_string().contains("both"));
    }

    #[test]
    fn descriptions_are_one_bounded_line_on_a_listed_scheduler() {
        let with = |text: &str| {
            Catalog::parse(&format!(
                r#"{{"version":3,"profiles":[{{"id":"default","label":"D"}}],
                    "experimental":["scx_flow"],"descriptions":{{"scx_flow":{}}}}}"#,
                serde_json::to_string(text).unwrap()
            ))
        };
        with("Orders tasks by virtual deadline.").unwrap();
        with(&"ż".repeat(256)).unwrap();
        for bad in ["", &"x".repeat(257), "two\nlines"] {
            assert!(with(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn days_are_calendar_dates_written_one_way() {
        let dated = |day: &str| {
            Catalog::parse(&format!(
                r#"{{"version":3,"profiles":[{{"id":"default","label":"D"}}],
                    "experimental":["scx_flow"],"updated":{{"scx_flow":"{day}"}}}}"#
            ))
        };
        for ok in ["2024-02-29", "2000-02-29", "2026-01-31", "2026-04-30"] {
            dated(ok).unwrap();
        }
        for bad in [
            "2025-02-29",
            "2100-02-29",
            "2026-04-31",
            "2026-13-01",
            "2026-00-10",
            "2026-01-00",
            "26-01-01",
            "2026-1-01",
            "2026/01/01",
            "2026-01-01T00:00",
            "\u{ff12}026-01-01",
            "",
        ] {
            let err = dated(bad).unwrap_err();
            assert!(format!("{err:#}").contains("day"), "{bad:?}: {err:#}");
        }
    }

    #[test]
    fn schedulers_are_names_or_plain_absolute_paths() {
        validate_sched("scx_lavd").unwrap();
        validate_sched("/usr/local/bin/scx_lavd-git").unwrap();
        for bad in [
            "",
            "scx_",
            "lavd",
            "scx_lavd x",
            "scx_$(id)",
            "/scx_lavd",
            "/tmp/scx_lavd",
            "/home/me/bin/scx_lavd",
            "/usr/bin/../scx_lavd",
            "usr/bin/scx_lavd",
            "/usr/bin/scx_lavd/",
        ] {
            assert!(validate_sched(bad).is_err(), "{bad:?}");
        }
        validate_name("scx_lavd").unwrap();
        assert!(validate_name("/usr/bin/scx_lavd").is_err());
        assert_eq!(sched_name("/usr/bin/scx_lavd"), "scx_lavd");
        assert_eq!(sched_name("scx_lavd"), "scx_lavd");
    }

    #[test]
    fn options_come_from_the_allowlist() {
        for ok in ["-s", "20000", "--pinned-slice-us=500", "a,b:c/d+e"] {
            validate_arg(ok).unwrap();
        }
        for bad in ["", "-s 5", "$HOME", "'x'", "a;b", "a\nb", "*", "--x=y|z"] {
            assert!(validate_arg(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn unknown_keys_and_other_versions_are_errors() {
        assert!(Catalog::parse(r#"{"version":3,"recommended":[]}"#).is_err());
        assert!(Catalog::parse(r#"{"version":0,"recommended":[]}"#).is_err());
        assert!(
            Catalog::parse(
                r#"{"version":1,"recommended":[{"id":"default","label":"D","action":"stop"}]}"#
            )
            .is_err()
        );
        assert!(
            Catalog::parse(r#"{"version":1,"recommended":[{"id":"default","label":"D"}],"x":1}"#)
                .is_err()
        );
        // `hidden` may be left out.
        Catalog::parse(r#"{"version":1,"recommended":[{"id":"default","label":"D"}]}"#).unwrap();
    }

    /// A repeated key is an error, not a last-one-wins: the file will
    /// hold options that run as root, and a reader that silently takes
    /// one of two values is not reading what was written.
    #[test]
    fn duplicate_keys_are_errors() {
        for (what, text) in [
            (
                "label",
                r#"{"version":2,"recommended":[{"id":"default","label":"A","label":"B"}]}"#,
            ),
            (
                "version",
                r#"{"version":1,"version":2,"recommended":[{"id":"default","label":"D"}]}"#,
            ),
            (
                "args",
                r#"{"version":2,"recommended":[{"id":"default","label":"D"},
                   {"id":"p","label":"P","sched":"scx_eevdf","args":["-v"],"args":[]}]}"#,
            ),
        ] {
            let err = Catalog::parse(text).unwrap_err();
            assert!(
                format!("{err:#}").contains("duplicate field"),
                "{what}: {err:#}"
            );
        }
    }

    #[test]
    fn text_fields_are_bounded() {
        let mut e = entry("default");
        e.label = String::new();
        assert!(validate_entry(&e).is_err());
        e.label = "x".repeat(65);
        assert!(validate_entry(&e).is_err());
        e.label = "ok".into();
        e.description = "tab\there".into();
        assert!(validate_entry(&e).is_err());
        e.description = "zażółć gęślą jaźń".into();
        validate_entry(&e).unwrap();
    }

    #[test]
    fn a_named_file_loads_as_is_and_a_missing_or_bad_one_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("catalog.json");
        fs::write(
            &path,
            catalog(&["default", "scx_lavd"], &[]).render().unwrap(),
        )
        .unwrap();
        let loaded = load_file(&path).unwrap();
        assert_eq!(
            (loaded.source.as_path(), loaded.catalog.profiles.len()),
            (path.as_path(), 2)
        );
        assert!(load_file(&dir.path().join("absent.json")).is_err());
        fs::write(&path, "{").unwrap();
        assert!(load_file(&path).is_err());
    }

    #[test]
    fn load_against_scratch_files() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let admin = dir.join("etc").join("catalog.json");
        let shipped = dir.join("share").join("catalog.json");
        fs::create_dir_all(shipped.parent().unwrap()).unwrap();
        let c = catalog(&["default", "scx_lavd"], &[]);
        fs::write(&shipped, c.render().unwrap()).unwrap();

        let loaded = load_from(&[&admin, &shipped]).unwrap();
        assert_eq!(loaded.source, shipped);
        assert!(!is_customized_at(&admin));

        let custom = catalog(&["default", "scx_rusty"], &["scx_lavd"]);
        fs::create_dir_all(admin.parent().unwrap()).unwrap();
        fs::write(&admin, custom.render().unwrap()).unwrap();
        let loaded = load_from(&[&admin, &shipped]).unwrap();
        assert_eq!(
            (loaded.source.as_path(), &loaded.catalog),
            (admin.as_path(), &custom)
        );
        assert!(is_customized_at(&admin));

        // A broken override is an error, not a fallback to the shipped
        // catalog.
        fs::write(&admin, "{").unwrap();
        assert!(load_from(&[&admin, &shipped]).is_err());
        // So is an override that is a symlink to nothing: the admin set
        // something up and it is broken, which is not the same as none.
        fs::remove_file(&admin).unwrap();
        std::os::unix::fs::symlink(admin.with_file_name("missing.json"), &admin).unwrap();
        let err = load_from(&[&admin, &shipped]).unwrap_err();
        assert!(format!("{err:#}").contains("symlink"), "{err:#}");
        fs::remove_file(&admin).unwrap();
        // And a trusted path that is a symlink to a valid file is refused.
        std::os::unix::fs::symlink(&shipped, &admin).unwrap();
        let err = load_checked(&[&admin, &shipped], Some(&admin)).unwrap_err();
        assert!(format!("{err:#}").contains("symlink"), "{err:#}");
        fs::remove_file(&admin).unwrap();
        // A trusted directory that is a dangling symlink is a broken
        // configuration, not an absent one.
        let etc = admin.parent().unwrap().to_path_buf();
        fs::remove_dir_all(&etc).unwrap();
        std::os::unix::fs::symlink(dir.join("no-such-dir"), &etc).unwrap();
        let err = load_checked(&[&admin, &shipped], Some(&admin)).unwrap_err();
        assert!(format!("{err:#}").contains("symlink"), "{err:#}");
        assert!(is_customized_at(&admin));
        fs::remove_file(&etc).unwrap();

        assert_eq!(load_from(&[&admin, &shipped]).unwrap().source, shipped);
        assert!(load_from(&[&admin]).is_err());
    }

    /// Options run as root on a user's say-so, so a custom profile is
    /// taken only from the trusted file. Anywhere else it is an error,
    /// not an entry quietly dropped; a file named for listing is read
    /// as is, since nothing starts from it.
    #[test]
    fn custom_profiles_load_only_from_the_trusted_file() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let admin = dir.join("etc").join("catalog.json");
        let shipped = dir.join("share").join("catalog.json");
        fs::create_dir_all(admin.parent().unwrap()).unwrap();
        fs::create_dir_all(shipped.parent().unwrap()).unwrap();
        let with = with_profile(
            catalog(&["default"], &[]),
            profile("latency", "scx_eevdf", &["--slice-us", "1600"]),
        );
        fs::write(&shipped, with.render().unwrap()).unwrap();
        let err = load_from(&[&shipped]).unwrap_err();
        assert!(format!("{err:#}").contains("custom profiles"), "{err:#}");
        assert!(load_file(&shipped).is_ok());

        fs::write(&admin, with.render().unwrap()).unwrap();
        // Trusted by path, with the file and directory as this test
        // created them (owned by the caller, not group or world
        // writable): the profile loads.
        let loaded = load_checked(&[&admin, &shipped], Some(&admin));
        match loaded {
            Ok(loaded) => assert!(loaded.catalog.has_custom_profiles()),
            // An umask that leaves the scratch directory group-writable
            // fails the trust check instead, which is not this test's
            // subject.
            Err(err) => assert!(!format!("{err:#}").contains("custom profiles"), "{err:#}"),
        }
    }
}
