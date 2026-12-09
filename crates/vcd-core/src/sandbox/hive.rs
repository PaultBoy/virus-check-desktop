//! Read-only parsing of the Sandboxie box registry hive.
//!
//! The sample writes the hive, so it is hostile input: the file is bounded,
//! only the known persistence keys are read, and the host never mounts it.

use std::collections::BTreeMap;
use std::path::Path;

use nt_hive::{Hive, KeyNode};

/// The box hive is an overlay; a sample cannot legitimately grow it past this.
const MAX_HIVE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_VALUES: usize = 500;
const MAX_NAME: usize = 512;

/// Persistence values found in the hive, formatted as `HKCU\...\value` or
/// `HKLM\...\value`, with a hash of the data so a before/after diff also
/// detects a changed value.
pub(crate) fn persistence_values(path: &Path) -> Result<BTreeMap<String, u64>, String> {
    let metadata = std::fs::metadata(path).map_err(|error| error.to_string())?;
    if !metadata.is_file() {
        return Err("not a regular file".to_string());
    }
    if metadata.len() > MAX_HIVE_BYTES {
        return Err("hive is larger than 16 MB".to_string());
    }
    let data = std::fs::read(path).map_err(|error| error.to_string())?;
    let hive = Hive::new(data.as_slice()).map_err(|error| error.to_string())?;
    let root = hive.root_key_node().map_err(|error| error.to_string())?;
    let mut values = BTreeMap::new();
    for target in TARGETS {
        let Some(key_node) = lookup_ci(&root, &format!("{}\\{}", target.hive, target.path)) else {
            continue;
        };
        let key_node = key_node.map_err(|error| error.to_string())?;
        let Some(list) = key_node.values() else {
            continue;
        };
        let list = list.map_err(|error| error.to_string())?;
        for value in list {
            let value = value.map_err(|error| error.to_string())?;
            let name = value.name().map_err(|error| error.to_string())?.to_string();
            if name.is_empty() || name.len() > MAX_NAME {
                continue;
            }
            if let Some(selected) = target.selected
                && !selected
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(&name))
            {
                continue;
            }
            let data = value
                .data()
                .map_err(|error| error.to_string())?
                .into_vec()
                .map_err(|error| error.to_string())?;
            values.insert(
                format!("{}\\{}\\{name}", target.display, target.path),
                fnv1a(&data),
            );
            if values.len() >= MAX_VALUES {
                return Ok(values);
            }
        }
    }
    Ok(values)
}

struct Target {
    /// Sandboxie's wrapper below the box hive root.
    hive: &'static str,
    /// Key below the wrapper; the display prefix carries the mapped hive.
    path: &'static str,
    selected: Option<&'static [&'static str]>,
    display: &'static str,
}

/// The box hive root has `user` and `machine` wrappers; `user\current` is HKCU
/// and `machine\software`/`machine\System` are HKLM. Only the keys the
/// behavior rules understand are read.
const TARGETS: &[Target] = &[
    Target {
        hive: r"user\current",
        path: r"Software\Microsoft\Windows\CurrentVersion\Run",
        selected: None,
        display: "HKCU",
    },
    Target {
        hive: r"user\current",
        path: r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        selected: None,
        display: "HKCU",
    },
    Target {
        hive: r"user\current",
        path: r"Software\Microsoft\Windows\CurrentVersion\RunServices",
        selected: None,
        display: "HKCU",
    },
    Target {
        hive: r"user\current",
        path: r"Software\Microsoft\Windows\CurrentVersion\RunServicesOnce",
        selected: None,
        display: "HKCU",
    },
    Target {
        hive: r"user\current",
        path: r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        selected: None,
        display: "HKCU",
    },
    Target {
        hive: r"user\current",
        path: r"Software\Microsoft\Windows NT\CurrentVersion\Windows",
        selected: Some(&["AppInit_DLLs", "Load", "Run"]),
        display: "HKCU",
    },
    Target {
        hive: r"user\current",
        path: r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
        selected: Some(&["Shell", "Userinit", "Taskman", "AppSetup"]),
        display: "HKCU",
    },
    Target {
        hive: r"machine\software",
        path: r"Microsoft\Windows\CurrentVersion\Run",
        selected: None,
        display: r"HKLM\Software",
    },
    Target {
        hive: r"machine\software",
        path: r"Microsoft\Windows\CurrentVersion\RunOnce",
        selected: None,
        display: r"HKLM\Software",
    },
    Target {
        hive: r"machine\software",
        path: r"Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        selected: None,
        display: r"HKLM\Software",
    },
    Target {
        hive: r"machine\software",
        path: r"Microsoft\Windows NT\CurrentVersion\Windows",
        selected: Some(&["AppInit_DLLs", "Load", "Run"]),
        display: r"HKLM\Software",
    },
    Target {
        hive: r"machine\software",
        path: r"Microsoft\Windows NT\CurrentVersion\Winlogon",
        selected: Some(&["Shell", "Userinit", "Taskman", "AppSetup"]),
        display: r"HKLM\Software",
    },
];

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Registry names compare case-insensitively in Windows; the hive stores the
/// original case, and the box wrappers are lower-case, so the crate's exact
/// `subpath` is not enough.
fn lookup_ci<'h, 'd>(
    root: &KeyNode<'h, &'d [u8]>,
    path: &str,
) -> Option<Result<KeyNode<'h, &'d [u8]>, nt_hive::NtHiveError>> {
    let mut current = root.clone();
    for component in path.split('\\').filter(|component| !component.is_empty()) {
        let subkeys = current.subkeys()?;
        let subkeys = match subkeys {
            Ok(subkeys) => subkeys,
            Err(error) => return Some(Err(error)),
        };
        let mut found = None;
        for child in subkeys {
            let child = match child {
                Ok(child) => child,
                Err(error) => return Some(Err(error)),
            };
            let name = match child.name() {
                Ok(name) => name.to_string(),
                Err(error) => return Some(Err(error)),
            };
            if name.eq_ignore_ascii_case(component) {
                found = Some(child);
                break;
            }
        }
        current = found?;
    }
    Some(Ok(current))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_hive_is_an_error() {
        let path = std::env::temp_dir().join("vcd-no-such-hive-file");
        assert!(persistence_values(&path).is_err());
    }

    #[test]
    #[ignore = "reads a live Sandboxie box hive from VCD_BOX_HIVE"]
    fn the_live_box_hive_contains_the_probe_run_value() {
        let path = std::env::var("VCD_BOX_HIVE").expect("VCD_BOX_HIVE");
        let values = persistence_values(Path::new(&path)).expect("parse the box hive");
        assert!(
            values.keys().any(|key| key.ends_with(r"\Run\VcdHiveProbe")),
            "values: {values:?}"
        );
    }
}
