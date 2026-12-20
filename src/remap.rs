//! `[remap]`: show a host tree at a different path inside the sandbox.
//!
//! Some trees live at a path that says more than it should — a customer's name, a project
//! nobody outside should hear of — and every `pwd`, compiler diagnostic and log line inside
//! the sandbox repeats it. A remap moves the tree: `"~/code/client/proj" = "/work"` puts
//! that directory at `/work`, and `lim` run from `proj/src` lands in `/work/src`.
//!
//! **This is the one deliberate break of the same-path rule**, and it is opt-in for exactly
//! that reason. Absolute paths written inside a remapped tree (`compile_commands.json`,
//! ccache, a diagnostic an editor on the host tries to open) name `/work`, which means
//! nothing outside. Someone asking for a remap is asking for that trade.
//!
//! It is **cosmetic, not a secret**. The kernel still reports the host path: the root field
//! of `/proc/self/mountinfo` names the source directory of every bind, and no mount option
//! hides it. That matches limes' threat model — it stops the path turning up by accident,
//! not a process that goes looking.
//!
//! ## Which remap applies
//!
//! Exactly one, or none. Every `[remap]` entry whose host path contains the workspace is a
//! candidate, and the **deepest** host path wins: a remap for `~/code/client` covers every
//! repo beneath it, and a repo's own entry refines it rather than fighting it. An exact
//! tie (the same directory named twice) is last-wins, in the order the layers are pushed —
//! config first, then project files shallowest-first — so the most specific layer decides,
//! as it does for `[mounts]`.
//!
//! ## What moves
//!
//! Every mount at or below the remapped host path, not only the workspace. A `hide` or a
//! `--ro` on a subdirectory has to move with the tree it sits in: left at the host path it
//! would no longer nest inside the remapped mount, and it would put the very path the remap
//! exists to hide back into the sandbox. A mount *above* the host path (a `~/code = "ro"`
//! entry) cannot move — it carries other trees too — so it stays, and `run` warns that the
//! real path is still reachable through it.
//!
//! `Mount` itself stays a same-path policy. The remap is applied when the Linux backend
//! renders the table, which keeps the precedence engine, `dedupe` and the nesting sort
//! working on host paths exactly as before. The macOS backend refuses a remap outright:
//! Seatbelt filters paths, it cannot move them.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use anyhow::{Result, bail};

use crate::config;
#[cfg(target_os = "linux")]
use crate::mounts::MountArg;

/// One `[remap]` entry, resolved, tagged with the file that wrote it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Canonical host directory.
    pub host: PathBuf,
    /// Where it appears inside the sandbox. Absolute and lexically normal — see `check_dest`.
    pub dest: PathBuf,
    pub source: String,
}

/// The remap in effect for one run: host prefix → sandbox prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Remap {
    pub host: PathBuf,
    pub dest: PathBuf,
    pub source: String,
}

/// Resolve a `[remap]` table. `base` is the project file's own directory, as for `[mounts]`.
///
/// A host path that does not exist is skipped rather than refused, unlike a mount. A remap
/// grants nothing and mounts nothing; it only applies when the workspace is beneath it, and
/// a workspace cannot be beneath a directory that is not there. Skipping is what lets a
/// synced config drop-in name trees that exist on only some machines.
pub(crate) fn entries(
    table: &BTreeMap<String, String>,
    base: Option<&Path>,
    source: &str,
) -> Result<Vec<Entry>> {
    let mut out = Vec::new();
    for (raw, dest) in table {
        let dest = check_dest(raw, dest, source)?;
        let path = config::expand(raw, base)?;
        let Ok(host) = path.canonicalize() else { continue };
        if !host.is_dir() {
            bail!("{source}: remap `{raw}` names {}, which is not a directory", host.display());
        }
        out.push(Entry { host, dest, source: source.to_string() });
    }
    Ok(out)
}

/// Refuse a destination that cannot work, before anything looks at the host.
///
/// Absolute, because there is no cwd inside the sandbox to resolve it against. Lexically
/// normal, because `/work/../usr` would be compared as one path and mounted as another. Not
/// `/`, and not under the kernel's own trees or the image's rescue busybox, which a bind
/// would shadow. Overlap with the sandbox's *other* mounts depends on the whole spec, so
/// `check_overlap` handles it once that exists.
fn check_dest(raw: &str, dest: &str, source: &str) -> Result<PathBuf> {
    let p = PathBuf::from(dest);
    if !p.is_absolute() {
        bail!("{source}: remap `{raw}` = \"{dest}\" must be an absolute path inside the sandbox");
    }
    if p.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        bail!("{source}: remap `{raw}` = \"{dest}\" must not contain `.` or `..`");
    }
    // `PathBuf::from` keeps a trailing slash out of `components`, so this is the normal form.
    let p: PathBuf = p.components().collect();
    if p == Path::new("/") {
        bail!("{source}: remap `{raw}` cannot be the sandbox's `/`");
    }
    for reserved in ["/proc", "/sys", "/dev", "/limes"] {
        if p.starts_with(reserved) {
            bail!(
                "{source}: remap `{raw}` = \"{dest}\" lands under {reserved}, which limes cannot mount over"
            );
        }
    }
    Ok(p)
}

/// The remap that applies to `workspace`: the deepest host path containing it, last-wins on
/// a tie. `None` when no entry contains it.
pub fn select(entries: &[Entry], workspace: &Path) -> Option<Remap> {
    let mut best: Option<&Entry> = None;
    for e in entries.iter().filter(|e| workspace.starts_with(&e.host)) {
        // `>=`, not `>`: a later entry for the same depth is a later layer, and it wins.
        if best.is_none_or(|b| e.host.components().count() >= b.host.components().count()) {
            best = Some(e);
        }
    }
    best.map(|e| Remap { host: e.host.clone(), dest: e.dest.clone(), source: e.source.clone() })
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl Remap {
    /// Where a host path appears inside the sandbox, if the remap moves it.
    pub fn translate(&self, p: &Path) -> Option<PathBuf> {
        let rel = p.strip_prefix(&self.host).ok()?;
        Some(if rel.as_os_str().is_empty() { self.dest.clone() } else { self.dest.join(rel) })
    }

    /// Where a host path appears inside the sandbox: moved, or where it already was.
    pub fn apply(&self, p: &Path) -> PathBuf {
        self.translate(p).unwrap_or_else(|| p.to_path_buf())
    }
}

/// Refuse a destination that would collide with another mount of the sandbox.
///
/// `others` is every mount the remap did *not* move. Two ways to collide, both refused:
///
/// - **Shadowing.** A destination at or above another mount (`/usr`, `/etc`, or `/home`
///   while `$HOME` is a tmpfs there) would bury it, and the sandbox would lose its userland
///   or its home without a word.
/// - **Landing in a bind.** Under a *bind* the mountpoint would be created on the host: in a
///   read-only one Docker fails with an error that names neither the remap nor the config,
///   in a read-write one it quietly makes a directory in the user's real tree. Under a
///   *tmpfs* (`/tmp`, `$HOME`) it is fine — that is where Docker puts the workspace already.
#[cfg(target_os = "linux")]
pub fn check_overlap(remap: &Remap, others: &[MountArg]) -> Result<()> {
    for m in others {
        let (path, bind) = match m {
            MountArg::Bind(b) => (Path::new(&b.dst), true),
            MountArg::Tmpfs(t) => (Path::new(&t.path), false),
        };
        let collides = path.starts_with(&remap.dest)
            || (bind && remap.dest.starts_with(path) && path != Path::new("/"));
        if collides {
            bail!(
                "{}: remap `{}` = \"{}\" collides with the sandbox's own mount at {} — \
                 pick a destination that is neither above nor inside it, such as /work",
                remap.source,
                remap.host.display(),
                remap.dest.display(),
                path.display()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(host: &str, dest: &str, source: &str) -> Entry {
        Entry { host: host.into(), dest: dest.into(), source: source.into() }
    }

    #[test]
    fn the_deepest_containing_host_path_wins() {
        let es = [entry("/c", "/outer", "config"), entry("/c/proj", "/work", "local")];
        let r = select(&es, Path::new("/c/proj/src")).expect("a remap applies");
        assert_eq!(r.dest, PathBuf::from("/work"));
        // Order does not decide depth: the deeper one wins from either side.
        let es = [entry("/c/proj", "/work", "local"), entry("/c", "/outer", "config")];
        assert_eq!(select(&es, Path::new("/c/proj")).unwrap().dest, PathBuf::from("/work"));
    }

    /// The same directory named twice is a tie on depth, so the later layer decides — a
    /// project file beats the machine's config, as it does for `[mounts]`.
    #[test]
    fn a_tie_is_last_wins() {
        let es = [entry("/c/proj", "/a", "config"), entry("/c/proj", "/b", "local")];
        assert_eq!(select(&es, Path::new("/c/proj")).unwrap().dest, PathBuf::from("/b"));
    }

    /// `starts_with` is component-wise, so `/c/project` is not inside `/c/proj`.
    #[test]
    fn a_sibling_with_a_shared_prefix_is_not_covered() {
        assert_eq!(select(&[entry("/c/proj", "/work", "x")], Path::new("/c/project")), None);
    }

    /// `lim` from a subdirectory lands at the matching subdirectory of the destination.
    #[test]
    fn a_subdirectory_keeps_its_place_under_the_destination() {
        let r = select(&[entry("/c/proj", "/work", "x")], Path::new("/c/proj")).unwrap();
        assert_eq!(r.apply(Path::new("/c/proj")), PathBuf::from("/work"));
        assert_eq!(r.apply(Path::new("/c/proj/src/foo")), PathBuf::from("/work/src/foo"));
        assert_eq!(r.apply(Path::new("/usr")), PathBuf::from("/usr"), "outside: untouched");
        assert_eq!(r.translate(Path::new("/c")), None, "an ancestor cannot move");
    }

    #[test]
    fn a_destination_must_be_absolute_and_normal() {
        assert!(check_dest(".", "work", "f").is_err());
        assert!(check_dest(".", "/work/../usr", "f").is_err());
        assert!(check_dest(".", "/", "f").is_err());
        assert!(check_dest(".", "/proc/x", "f").is_err());
        assert!(check_dest(".", "/limes", "f").is_err());
        assert_eq!(check_dest(".", "/work/", "f").unwrap(), PathBuf::from("/work"));
    }

    /// The error names the file that wrote the entry, not just "config".
    #[test]
    fn a_bad_destination_names_its_source() {
        let msg = check_dest(".", "work", "/p/.limes.local.toml").unwrap_err().to_string();
        assert!(msg.contains("/p/.limes.local.toml"), "{msg}");
    }

    #[test]
    fn a_relative_host_path_resolves_against_the_files_directory() {
        let dir = std::env::temp_dir().join(format!("limes-remap-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("proj")).unwrap();
        let table = BTreeMap::from([("proj".to_string(), "/work".to_string())]);
        let es = entries(&table, Some(&dir), "f").unwrap();
        assert_eq!(es[0].host, dir.join("proj").canonicalize().unwrap());
    }

    /// Nothing there means nothing can be beneath it: skipped, not refused.
    #[test]
    fn a_missing_host_path_is_skipped() {
        let table =
            BTreeMap::from([("/nonexistent-limes-remap-probe".to_string(), "/work".to_string())]);
        assert_eq!(entries(&table, None, "f").unwrap(), vec![]);
    }

    #[cfg(target_os = "linux")]
    mod overlap {
        use super::*;
        use crate::mounts::{Bind, Tmpfs};

        fn remap(dest: &str) -> Remap {
            Remap { host: "/c/proj".into(), dest: dest.into(), source: "f".into() }
        }

        fn sandbox() -> Vec<MountArg> {
            vec![
                MountArg::Bind(Bind::new("/usr", "/usr", true)),
                MountArg::Bind(Bind::new("/c/code", "/c/code", true)),
                MountArg::Tmpfs(Tmpfs::new(Path::new("/tmp"), "exec")),
                MountArg::Tmpfs(Tmpfs::new(Path::new("/home/u"), "exec")),
            ]
        }

        #[test]
        fn a_free_destination_passes() {
            check_overlap(&remap("/work"), &sandbox()).unwrap();
        }

        /// Under a tmpfs is where the workspace lands today anyway.
        #[test]
        fn a_destination_inside_a_tmpfs_passes() {
            check_overlap(&remap("/home/u/work"), &sandbox()).unwrap();
            check_overlap(&remap("/tmp/work"), &sandbox()).unwrap();
        }

        #[test]
        fn shadowing_a_mount_is_refused() {
            assert!(check_overlap(&remap("/usr"), &sandbox()).is_err());
            assert!(check_overlap(&remap("/home"), &sandbox()).is_err(), "buries $HOME");
        }

        /// Inside a bind the mountpoint would be made on the host.
        #[test]
        fn landing_inside_a_bind_is_refused() {
            let msg = check_overlap(&remap("/usr/work"), &sandbox()).unwrap_err().to_string();
            assert!(msg.contains("/usr"), "{msg}");
            assert!(check_overlap(&remap("/c/code/x"), &sandbox()).is_err());
        }
    }
}
