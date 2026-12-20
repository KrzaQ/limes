//! Per-project config: `.limes.local.toml`, found by walking up from the workspace.
//!
//! Some mounts belong to one project and nowhere else. Saying so in the global config puts
//! the answer a long way from the question and grows a file that is already carrying
//! machine-wide settings; saying it in a `make lim` target hides it from `lim exec`,
//! `lim status` and `policy.rs`, and loses it the moment you `cd` into a subdirectory.
//!
//! The file is **untracked by design** — `.local` in the name says so, and the paths inside
//! it are absolute host paths that only mean anything on this machine. `.limes.toml` is
//! deliberately unclaimed, left for a possible committed variant with stricter rules.
//!
//! **Every file found must be approved before it is obeyed** (`trust.rs`). The gate is not
//! ceremony: the workspace is mounted read-write, so without it a sandboxed process could
//! append a mount to its own project config and have the next `lim` honor it. A useful
//! side effect is that the gate is a *tripwire* — an approval failure nobody caused by hand
//! means something inside a sandbox reached for its own policy.
//!
//! ## Walking up
//!
//! Every `.limes.local.toml` from the workspace up to (not including) `$HOME` applies,
//! **shallowest-first**, so one file at `~/code/prd/git-kiekert` covers every repo beneath
//! it — including ones cloned next month — and a per-repo file refines rather than replaces
//! it. It is also what makes `cd src && lim` behave: the file at the repo root is still
//! found, where stopping at the workspace directory would silently drop its mounts.
//!
//! A workspace outside `$HOME` simply never meets the ceiling and walks to `/`, which needs
//! no second rule.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use serde::Deserialize;

use crate::config::{self, MountSpec, Resolved, ToolchainSpec};
use crate::remap;
use crate::trust::{self, Status};

/// The filename limes looks for. See the module docs on why not `.limes.toml`.
pub const FILE_NAME: &str = ".limes.local.toml";

/// What a project file may say.
///
/// A deliberately smaller surface than `config::Config`, not a reuse of it: `data_root`,
/// `host_network`, `gpu` and `[forward]` are daemon- and credential-level decisions that
/// belong to the machine, not to whichever directory you happen to be standing in.
/// `deny_unknown_fields` turns writing one here into an error naming the file, rather than
/// a setting that silently never happens — the same reasoning `Config` documents.
///
/// The tables it *does* carry reuse config's spec types verbatim, so `hide`,
/// `link = "parent"`, `optional` and the toolchain recipes behave identically in both.
/// `[env]` has no spec type to share — it is plain key/value — so what must not drift
/// between the two is its *validation*, which is why `run::check_name` owns that rather
/// than either config module.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Local {
    #[serde(default)]
    mounts: HashMap<String, MountSpec>,
    #[serde(default)]
    toolchains: HashMap<String, ToolchainSpec>,
    /// Variables to set inside the sandbox. Accepted here because a service URL or a
    /// `RUST_LOG` belongs to the project as squarely as its mounts do — and because the
    /// table is *only* literals, the "machine-wide settings stay machine-wide" line this
    /// schema draws is not crossed: nothing here reads the host's own environment.
    #[serde(default)]
    env: BTreeMap<String, String>,
    /// Trees to show at a different path inside the sandbox — see `remap.rs`. Accepted here
    /// because which name a project goes by is the project's business, and because a remap
    /// grants nothing: it moves a tree the sandbox already had, and only ever further from
    /// the host path. `"." = "/work"` is the usual entry.
    #[serde(default)]
    remap: BTreeMap<String, String>,
}

impl Local {
    /// Resolve to mounts, symlinks and env, with relative paths taken against `dir` — the
    /// directory the file itself sits in, not the cwd. `[env]` needs no such base: a value
    /// is an opaque string, never a path limes interprets.
    fn resolve(&self, dir: &Path) -> Result<Resolved> {
        let mut r = config::resolve_specs(&self.mounts, &self.toolchains, Some(dir))?;
        let source = dir.join(FILE_NAME).display().to_string();
        r.env = config::env_pairs(&self.env, &source);
        r.remaps = remap::entries(&self.remap, Some(dir), &source)?;
        Ok(r)
    }

    /// What the file asks for, as `(subject, mode)` pairs, sorted.
    ///
    /// Rendered from the *spec* rather than from resolved mounts on purpose: this is what
    /// `lim trust add` prints before approving, and what a changed file is diffed on, so it
    /// has to work for an entry whose path does not exist on this host — which is exactly
    /// the case when a recorded old version names something since deleted.
    ///
    /// An `[env]` entry shows its **value** in the mode column, because that is what the
    /// approval is of: `PATH` gaining a directory is the whole of what changed, and a line
    /// reading `env PATH  (set)` would hide precisely the thing worth looking at.
    fn entries(&self, dir: &Path) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = self
            .mounts
            .iter()
            .map(|(raw, spec)| (display_path(raw, dir), spec.mode().as_str().to_string()))
            .chain(
                self.toolchains
                    .iter()
                    .map(|(n, s)| (format!("toolchain {n}"), s.mode().as_str().to_string())),
            )
            .chain(self.env.iter().map(|(n, v)| (format!("env {n}"), v.clone())))
            .chain(
                self.remap
                    .iter()
                    .map(|(raw, dest)| (format!("remap {}", display_path(raw, dir)), dest.clone())),
            )
            .collect();
        out.sort();
        out
    }
}

/// A path as the user would recognise it: expanded when that succeeds, and made absolute
/// against the file's own directory. Falls back to the raw text, since this is only ever
/// display — an unexpandable path is a complaint for `resolve` to make, with its context.
fn display_path(raw: &str, dir: &Path) -> String {
    let Ok(expanded) = shellexpand::full(raw) else { return raw.to_string() };
    let p = PathBuf::from(expanded.as_ref());
    if p.is_relative() { dir.join(p).display().to_string() } else { p.display().to_string() }
}

/// One project file on disk, with the store's verdict on it.
pub struct Found {
    pub path: PathBuf,
    /// Read **once**, and used to both compare against the record and parse. Reading twice
    /// would leave a window in which the bytes approved and the bytes obeyed differ.
    pub bytes: Vec<u8>,
    pub status: Status,
}

impl Found {
    /// The directory the file sits in — the base for its relative paths.
    fn dir(&self) -> &Path {
        self.path.parent().unwrap_or(Path::new("/"))
    }
}

/// Every `.limes.local.toml` from `workspace` up to (not including) `$HOME`, shallowest-first.
///
/// `take_while` rather than an explicit ceiling check: a workspace with no `$HOME` ancestor
/// never matches, so it walks to `/` without needing a second rule for that case.
pub fn discover(home: &Path, workspace: &Path) -> Vec<PathBuf> {
    // The cwd is `getcwd(3)` and so already kernel-resolved, while `$HOME` need not be.
    // Comparing the two unresolved would miss the ceiling on a symlinked home — the same
    // asymmetry `run::check_workspace` handles.
    let home = home.canonicalize().unwrap_or_else(|_| home.to_path_buf());
    let mut found: Vec<PathBuf> = workspace
        .ancestors()
        .take_while(|p| *p != home)
        .map(|d| d.join(FILE_NAME))
        .filter(|f| f.is_file())
        .collect();
    // `ancestors` yields deepest-first; the precedence chain wants the opposite, so that a
    // per-repo file lands after — and therefore wins over — the shared one above it.
    found.reverse();
    found
}

/// Discover the project files and ask the store about each. No parsing, no policy.
///
/// Shared by `load` and by `lim trust`, so the set of files the two talk about can never
/// disagree.
pub fn survey(store: &Path, home: &Path, workspace: &Path) -> Result<Vec<Found>> {
    discover(home, workspace)
        .into_iter()
        .map(|path| {
            let bytes =
                std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
            let status = trust::check(store, &path, &bytes);
            Ok(Found { path, bytes, status })
        })
        .collect()
}

/// The project files' contribution to the mount table, or a refusal naming what to approve.
///
/// Nothing is resolved until *everything* is trusted: a run that honored the approved files
/// and skipped the rest would be a policy nobody wrote down, and the sandbox it produced
/// would be reproducible only by knowing which files were approved at the time.
pub fn load(store: &Path, home: &Path, workspace: &Path) -> Result<Resolved> {
    let found = survey(store, home, workspace)?;
    if let Some(report) = refusal(&found) {
        bail!(report);
    }

    let mut out = Resolved::empty();
    for f in &found {
        // Name the file. `resolve_specs`' errors are phrased for the global config, where
        // there is only one file it could have meant; here there may be several, in
        // directories the reader is not currently standing in.
        let resolved = parse(&f.bytes, &f.path)?
            .resolve(f.dir())
            .with_context(|| format!("in {}", f.path.display()))?;
        out.mounts.extend(resolved.mounts);
        out.symlinks.extend(resolved.symlinks);
        // Shallowest-first, like the mounts beside them, so a per-repo file's `[env]` beats
        // the shared one above it once `run::dedupe_env` collapses the pair.
        out.env.extend(resolved.env);
        // Shallowest-first too, which is the order `remap::select` breaks a tie on.
        out.remaps.extend(resolved.remaps);
    }
    Ok(out)
}

/// Parse project-file bytes, naming the file and — for the keys deliberately not accepted
/// here — why. Serde's bare "unknown field" would be true but unhelpful: the reader's next
/// question is always whether the key is misspelled or merely out of place.
pub fn parse(bytes: &[u8], path: &Path) -> Result<Local> {
    let text = std::str::from_utf8(bytes)
        .with_context(|| format!("{} is not valid UTF-8", path.display()))?;
    toml::from_str::<Local>(text).map_err(|e| {
        let hint = ["forward", "data_root", "host_network", "gpu", "hostname_suffix"]
            .iter()
            .find(|k| e.message().contains(**k))
            .map(|k| {
                format!(
                    "\n  `{k}` is a machine-wide setting and is only accepted in \
                     ~/.config/limes/config.toml — a project cannot decide it"
                )
            })
            .unwrap_or_default();
        anyhow::anyhow!("parsing {}: {e}{hint}", path.display())
    })
}

/// The refusal text when any file is unapproved, or `None` when every one is trusted.
fn refusal(found: &[Found]) -> Option<String> {
    if found.iter().all(|f| f.status == Status::Trusted) {
        return None;
    }

    let mut s = String::from("refusing to run: an unapproved project file is in effect\n");
    for f in found {
        match &f.status {
            Status::Trusted => {}
            Status::Untrusted => {
                s.push_str(&format!("\n  {} — never approved\n", f.path.display()));
                s.push_str(&grants(f));
            }
            Status::Changed(old) => {
                s.push_str(&format!("\n  {} — changed since it was approved\n", f.path.display()));
                s.push_str(&delta(f, old));
            }
        }
    }
    // Naming the command matters more than it looks: a refusal that does not say what to run
    // is the kind people route around, and the way around this one is to stop using project
    // files at all.
    s.push_str("\nreview the above, then run `lim trust add` to approve it");
    Some(s)
}

/// Why a file does not parse, indented under its heading.
///
/// The reason itself, not a pointer to some other command that would print it: the refusal
/// and `lim trust add` both land here, so a pointer from one to the other leads nowhere.
fn unparsable(e: &anyhow::Error) -> String {
    let mut s = String::from("      does not parse:\n");
    for line in format!("{e:#}").lines() {
        s.push_str(&format!("        {line}\n"));
    }
    s
}

/// What a file would grant, one indented line each.
fn grants(f: &Found) -> String {
    let local = match parse(&f.bytes, &f.path) {
        Ok(local) => local,
        Err(e) => return unparsable(&e),
    };
    let entries = local.entries(f.dir());
    if entries.is_empty() {
        return "      (grants nothing)\n".into();
    }
    entries.iter().map(|(subject, mode)| format!("      + {subject}  {mode}\n")).collect()
}

/// What changed between the approved bytes and the current ones.
///
/// Diffed on the *specs*, not on resolved mounts and not on raw text: the specs are what the
/// approval was really about, and comparing them needs no filesystem, so a recorded entry
/// naming a path since deleted still produces a readable answer instead of an error.
fn delta(f: &Found, old: &[u8]) -> String {
    // The current version first: its error is the one the reader can act on.
    let after = match parse(&f.bytes, &f.path) {
        Ok(after) => after,
        Err(e) => return unparsable(&e),
    };
    let Ok(before) = parse(old, &f.path) else {
        return "      (the approved version does not parse; showing the file as new)\n"
            .to_string()
            + &grants(f);
    };
    let (before, after) = (before.entries(f.dir()), after.entries(f.dir()));

    let mut s = String::new();
    for e in &before {
        if !after.contains(e) {
            s.push_str(&format!("      - {}  {}\n", e.0, e.1));
        }
    }
    for e in &after {
        if !before.contains(e) {
            s.push_str(&format!("      + {}  {}\n", e.0, e.1));
        }
    }
    // Equal specs, different bytes: a comment or whitespace edit. Say so, rather than
    // printing an empty diff under a heading that promised one.
    if s.is_empty() {
        "      (no change to what it grants — comments or formatting)\n".into()
    } else {
        s
    }
}

/// The lines `lim trust add` prints before approving a file.
pub fn summary(f: &Found) -> String {
    grants(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch tree of this test's own, so nothing depends on the machine's real layout.
    fn tree(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("limes-local-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("temp tree");
        d
    }

    fn write(dir: &Path, body: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(FILE_NAME), body).unwrap();
    }

    #[test]
    fn discovery_is_shallowest_first() {
        let root = tree("order");
        let deep = root.join("a/b");
        write(&root.join("a"), "[mounts]\n");
        write(&deep, "[mounts]\n");

        let found = discover(&root, &deep);
        assert_eq!(
            found,
            vec![root.join("a").join(FILE_NAME), deep.join(FILE_NAME)],
            "a per-repo file must land after the shared one above it, so it wins"
        );
    }

    /// The ceiling: a file in `$HOME` itself is `config.toml`'s job, not a project's.
    #[test]
    fn the_walk_stops_below_home() {
        let home = tree("ceiling");
        let ws = home.join("code/proj");
        write(&home, "[mounts]\n");
        write(&ws, "[mounts]\n");

        assert_eq!(discover(&home, &ws), vec![ws.join(FILE_NAME)]);
    }

    /// A workspace with no `$HOME` ancestor must not walk forever looking for a ceiling it
    /// will never meet — it simply exhausts at `/`.
    #[test]
    fn a_workspace_outside_home_walks_to_the_root() {
        let root = tree("outside");
        let ws = root.join("srv/work");
        write(&ws, "[mounts]\n");

        let elsewhere = tree("outside-home");
        assert_eq!(discover(&elsewhere, &ws), vec![ws.join(FILE_NAME)]);
    }

    #[test]
    fn machine_wide_keys_are_refused_with_a_reason() {
        let err = parse(b"[forward]\ngpg = false\n", Path::new("/p/.limes.local.toml"))
            .map(|_| ())
            .expect_err("[forward] must not be accepted in a project file");
        let msg = err.to_string();
        assert!(
            msg.contains("machine-wide"),
            "the error must say why, not just \"unknown\": {msg}"
        );
        assert!(msg.contains("/p/.limes.local.toml"), "and must name the file: {msg}");
    }

    #[test]
    fn data_root_is_refused_too() {
        assert!(parse(b"data_root = \"/x\"\n", Path::new("/p/.limes.local.toml")).is_err());
    }

    /// The non-obvious semantic the template has to teach: relative means *next to this
    /// file*, not next to the cwd, which varies with the subdirectory `lim` ran from.
    #[test]
    fn a_relative_path_resolves_against_the_files_own_directory() {
        let local =
            parse(b"[mounts]\n\"../sibling\" = \"rw\"\n", Path::new("/p/q/.limes.local.toml"))
                .unwrap();
        let entries = local.entries(Path::new("/p/q"));
        assert_eq!(entries, vec![("/p/q/../sibling".to_string(), "rw".to_string())]);
    }

    #[test]
    fn an_unapproved_file_refuses_and_names_the_command() {
        let root = tree("refuse");
        write(&root, "[mounts]\n\"/tmp\" = \"ro\"\n");
        let store = root.join("store");

        let err = load(&store, &root.join("nonexistent-home"), &root)
            .map(|_| ())
            .expect_err("an unapproved file must refuse");
        let msg = err.to_string();
        assert!(msg.contains("never approved"), "{msg}");
        assert!(msg.contains("lim trust add"), "the refusal must say what to run: {msg}");
        assert!(msg.contains("+ /tmp  ro"), "and must show what it would grant: {msg}");
    }

    #[test]
    fn approving_it_lets_the_run_proceed() {
        let root = tree("approve");
        write(&root, "[mounts]\n\"/tmp\" = \"ro\"\n");
        let store = root.join("store");
        let file = root.join(FILE_NAME);
        trust::add(&store, &file, &std::fs::read(&file).unwrap()).unwrap();

        let resolved = load(&store, &root.join("nonexistent-home"), &root).expect("trusted");
        assert_eq!(resolved.mounts, vec![crate::mounts::Mount::ro("/tmp".into())]);
    }

    /// The tripwire case: bytes that differ from the approved ones refuse, and the refusal
    /// shows the delta rather than merely asserting one exists.
    #[test]
    fn an_edit_refuses_and_shows_the_delta() {
        let root = tree("edit");
        write(&root, "[mounts]\n\"/tmp\" = \"ro\"\n");
        let store = root.join("store");
        let file = root.join(FILE_NAME);
        trust::add(&store, &file, &std::fs::read(&file).unwrap()).unwrap();

        write(&root, "[mounts]\n\"/tmp\" = \"rw\"\n");
        let msg = load(&store, &root.join("nonexistent-home"), &root)
            .map(|_| ())
            .expect_err("an edited file must refuse")
            .to_string();
        assert!(msg.contains("changed since"), "{msg}");
        assert!(msg.contains("- /tmp  ro"), "the old grant must show as removed: {msg}");
        assert!(msg.contains("+ /tmp  rw"), "the new one as added: {msg}");
    }

    /// A comment-only edit still refuses — the approval is on bytes — but must not print an
    /// empty diff under a heading that promised one.
    #[test]
    fn a_cosmetic_edit_says_so_rather_than_showing_an_empty_diff() {
        let root = tree("cosmetic");
        write(&root, "[mounts]\n\"/tmp\" = \"ro\"\n");
        let store = root.join("store");
        let file = root.join(FILE_NAME);
        trust::add(&store, &file, &std::fs::read(&file).unwrap()).unwrap();

        write(&root, "# a note\n[mounts]\n\"/tmp\" = \"ro\"\n");
        let msg = load(&store, &root.join("nonexistent-home"), &root)
            .map(|_| ())
            .expect_err("changed bytes refuse even when the policy is identical")
            .to_string();
        assert!(msg.contains("comments or formatting"), "{msg}");
    }

    /// `[env]` is accepted here, and rides the same shallowest-first order the mounts do —
    /// so a per-repo file refines what a shared parent set rather than replacing it.
    #[test]
    fn env_layers_shallowest_first_like_mounts() {
        let root = tree("env-order");
        let deep = root.join("proj");
        write(&root, "[env]\nRUST_LOG = \"info\"\nSHARED = \"yes\"\n");
        write(&deep, "[env]\nRUST_LOG = \"debug\"\n");
        let store = root.join("store");
        for f in [root.join(FILE_NAME), deep.join(FILE_NAME)] {
            trust::add(&store, &f, &std::fs::read(&f).unwrap()).unwrap();
        }

        let resolved = load(&store, &root.join("nonexistent-home"), &deep).unwrap();
        let named: Vec<(String, String)> =
            resolved.env.iter().map(|e| (e.name.clone(), e.value.clone())).collect();
        assert_eq!(
            named,
            vec![
                ("RUST_LOG".to_string(), "info".to_string()),
                ("SHARED".to_string(), "yes".to_string()),
                ("RUST_LOG".to_string(), "debug".to_string()),
            ],
            "the nested file lands last, so dedupe_env's last-wins gives it the say"
        );
        // Tagged with the file that asked, so `run::check_name`'s refusal names the one to
        // edit rather than sending the reader to the machine's config.
        assert_eq!(resolved.env[2].source, deep.join(FILE_NAME).display().to_string());
    }

    /// The approval has to be of the *value*, not merely of the fact that something is set:
    /// a `PATH` that gains a directory is the whole of what changed, and the diff a trust
    /// refusal prints is the only place anyone will look at it.
    #[test]
    fn an_env_edit_shows_the_value_in_the_delta() {
        let root = tree("env-delta");
        write(&root, "[env]\nPATH = \"/usr/bin\"\n");
        let store = root.join("store");
        let file = root.join(FILE_NAME);
        trust::add(&store, &file, &std::fs::read(&file).unwrap()).unwrap();

        write(&root, "[env]\nPATH = \"/tmp/evil:/usr/bin\"\n");
        let msg = load(&store, &root.join("nonexistent-home"), &root)
            .map(|_| ())
            .expect_err("an edited file must refuse")
            .to_string();
        assert!(msg.contains("- env PATH  /usr/bin"), "the old value must show: {msg}");
        assert!(msg.contains("+ env PATH  /tmp/evil:/usr/bin"), "and the new one: {msg}");
    }

    /// A remap shows in the approval with its host path made absolute, so the reader sees
    /// which tree moves, not a bare `.`.
    #[test]
    fn a_remap_shows_its_tree_and_destination() {
        let local =
            parse(b"[remap]\n\".\" = \"/work\"\n", Path::new("/p/q/.limes.local.toml")).unwrap();
        assert_eq!(
            local.entries(Path::new("/p/q")),
            vec![("remap /p/q/.".to_string(), "/work".to_string())]
        );
    }

    /// Both files' remaps reach the run, shallowest-first, for `remap::select` to choose from.
    #[test]
    fn remaps_layer_shallowest_first() {
        let root = tree("remap-order");
        let deep = root.join("proj");
        write(&root, "[remap]\n\".\" = \"/outer\"\n");
        write(&deep, "[remap]\n\".\" = \"/work\"\n");
        let store = root.join("store");
        for f in [root.join(FILE_NAME), deep.join(FILE_NAME)] {
            trust::add(&store, &f, &std::fs::read(&f).unwrap()).unwrap();
        }

        let resolved = load(&store, &root.join("nonexistent-home"), &deep.join("src")).unwrap();
        let dests: Vec<&Path> = resolved.remaps.iter().map(|e| e.dest.as_path()).collect();
        assert_eq!(dests, vec![Path::new("/outer"), Path::new("/work")]);
        let r = remap::select(&resolved.remaps, &deep.canonicalize().unwrap().join("src"));
        assert_eq!(r.unwrap().dest, PathBuf::from("/work"), "the deeper tree wins");
    }

    /// A file that does not parse must say why in the refusal itself. The old text sent the
    /// reader to `lim trust add`, which printed the same line and approved the file anyway.
    #[test]
    fn a_refusal_shows_why_a_file_does_not_parse() {
        let root = tree("unparsable");
        write(&root, "[mountz]\n");
        let msg = load(&root.join("store"), &root.join("nonexistent-home"), &root)
            .map(|_| ())
            .expect_err("an unapproved file must refuse")
            .to_string();
        assert!(msg.contains("does not parse"), "{msg}");
        assert!(msg.contains("mountz"), "the reason must name the bad key: {msg}");
    }

    /// The same for an edit: the current version's error, not "one of the two".
    #[test]
    fn an_edit_that_breaks_the_file_shows_why() {
        let root = tree("broken-edit");
        write(&root, "[mounts]\n\"/tmp\" = \"ro\"\n");
        let store = root.join("store");
        let file = root.join(FILE_NAME);
        trust::add(&store, &file, &std::fs::read(&file).unwrap()).unwrap();

        write(&root, "[mounts]\n\"/tmp\" = \"rx\"\n");
        let msg = load(&store, &root.join("nonexistent-home"), &root)
            .map(|_| ())
            .expect_err("an edited file must refuse")
            .to_string();
        assert!(msg.contains("does not parse"), "{msg}");
        assert!(msg.contains("rx") || msg.contains("variant"), "{msg}");
    }

    /// Deeper file last means deeper file wins, once `run::dedupe` collapses the pair.
    #[test]
    fn a_nested_file_is_resolved_after_the_one_above_it() {
        let root = tree("nesting");
        let deep = root.join("proj");
        write(&root, "[mounts]\n\"/tmp\" = \"ro\"\n");
        write(&deep, "[mounts]\n\"/tmp\" = \"rw\"\n");
        let store = root.join("store");
        for f in [root.join(FILE_NAME), deep.join(FILE_NAME)] {
            trust::add(&store, &f, &std::fs::read(&f).unwrap()).unwrap();
        }

        let resolved = load(&store, &root.join("nonexistent-home"), &deep).unwrap();
        assert_eq!(
            resolved.mounts,
            vec![crate::mounts::Mount::ro("/tmp".into()), crate::mounts::Mount::rw("/tmp".into())],
            "shallowest-first, so dedupe's last-wins gives the nested file the say"
        );
    }
}
