//! Rules that were changed while netd ran, in a file, so that a netd that starts
//! again after a crash does not let guests go where they no longer may.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::network::Rule;

/// The entry of the network's own rules. No guest can have a name with a space.
pub const ALL: &str = "all VMs";

/// They only count for who starts with the same rules again: other ones there are
/// a change too, and a later one.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Change {
    start: Vec<Rule>,
    now: Vec<Rule>,
}

pub struct SavedRules {
    path: PathBuf,
    changes: BTreeMap<String, Change>,
    /// What the network and each guest started with.
    started: BTreeMap<String, Vec<Rule>>,
}

/// Replaces a file as a whole, so that a crash does not leave half of it.
pub fn write(path: &Path, content: &impl Serialize) {
    let mut new = path.to_path_buf().into_os_string();
    new.push(".new");
    let text = serde_json::to_string_pretty(content).expect("plain data");
    if let Err(e) = std::fs::write(&new, text + "\n").and_then(|()| std::fs::rename(&new, path)) {
        eprintln!("netd: {}: {e}", path.display());
    }
}

/// What such a file has, or the default if there is none yet.
pub fn read<T: Default + for<'a> Deserialize<'a>>(path: &Path) -> Result<T, String> {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

impl SavedRules {
    pub fn open(path: PathBuf) -> Result<Self, String> {
        Ok(SavedRules { changes: read(&path)?, path, started: BTreeMap::new() })
    }

    /// The rules for one that starts with these.
    pub fn start(&mut self, who: &str, rules: Vec<Rule>) -> Vec<Rule> {
        let now = match self.changes.get(who) {
            Some(c) if c.start == rules => c.now.clone(),
            Some(_) => {
                self.forget(who);
                rules.clone()
            }
            None => rules.clone(),
        };
        self.started.insert(who.into(), rules);
        now
    }

    pub fn change(&mut self, who: &str, now: Vec<Rule>) {
        // It may just have been removed.
        let Some(start) = self.started.get(who).cloned() else { return };
        if start == now {
            if self.changes.remove(who).is_none() {
                return;
            }
        } else {
            self.changes.insert(who.into(), Change { start, now });
        }
        write(&self.path, &self.changes);
    }

    /// For a guest that was removed: one that comes later is a new one.
    pub fn forget(&mut self, who: &str) {
        self.started.remove(who);
        if self.changes.remove(who).is_some() {
            write(&self.path, &self.changes);
        }
    }
}
