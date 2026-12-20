//! Per-machine config: `~/.config/limes/config.toml` plus `config.d/*.toml` drop-ins.
//!
//! Standing default mounts, path-as-key so TOML's unique-key rule dedups for free.
//! `config.toml` is hand-written and unmanaged (like `~/.gitconfig`); `config.d/` holds
//! whole files owned by tools/installers (e.g. dotfiles ships one). Both are merged, with
//! `config.toml` winning on a key collision.
//!
//! ```toml
//! [mounts]
//! "/storage"             = "ro"                          # shorthand
//! "~/scratch"            = { mode = "rw" }
//! "~/.zshrc"             = { mode = "ro", link = "parent" }   # recreate the symlink,
//!                                                             # mount its target's dir
//! "~/.zshrc.local"       = { mode = "ro", optional = true }   # skip if absent
//! "~/.config/gh"         = "hide"                             # empty inside; a hole in
//!                                                             # a broader mount above
//!
//! [forward]
//! gpg = false                                                 # never forward gpg here
//!
//! [env]
//! RUST_LOG = "debug"                                          # set inside the sandbox
//!
//! [remap]
//! "~/code/client/proj" = "/work"                              # shown at /work inside
//! ```
//!
//! `[forward]` carries standing on/off switches for the credential and socket forwards,
//! for the same reason `[mounts]` exists: a preference that holds for every run on this
//! machine belongs in a file, not in a flag you retype each time. `[env]` is the same idea
//! for the sandbox's environment.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail};
use serde::Deserialize;

use crate::context::Context;
use crate::mounts::{self, Mount};
use crate::remap;

/// `deny_unknown_fields` so a key in the wrong place is an error rather than a silence.
/// Serde's default is to ignore what it doesn't recognise, which turns a mount written at
/// the top level instead of under `[mounts]` -- or a typo in `data_root` -- into a setting
/// that simply never happens, with limes reporting nothing at all.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    mounts: HashMap<String, MountSpec>,
    #[serde(default)]
    forward: Forward,
    /// Standing suffix for the sandbox hostname; `None` means mirror the host verbatim.
    /// `Option` for the same reason `Forward`'s fields are — so drop-ins merge field-by-field.
    #[serde(default)]
    hostname_suffix: Option<String>,
    /// Where the dedicated daemon keeps its images and layers; `None` means the default
    /// under `$HOME`. Exists because that default is unusable on a machine whose `$HOME`
    /// is a filesystem overlayfs won't stack on — see `util::unsupported_upperdir_fs`.
    #[serde(default)]
    data_root: Option<String>,
    /// Whether to give the sandbox the generated system gitconfig (see
    /// `identity::SYSTEM_GITCONFIG`); `None` means the built-in default, which is on.
    /// `Option` for the same reason `Forward`'s fields are — field-by-field drop-in merge.
    #[serde(default)]
    system_gitconfig: Option<bool>,
    /// Give the sandbox the host network (rootlesskit's namespace, not the real host's).
    /// `None` means the built-in default, which is on — see `RunSpec::host_network`.
    #[serde(default)]
    host_network: Option<bool>,
    /// Pass the GPU (DRM render nodes + `/dev/nvidia*`) into the sandbox. `None` means the
    /// built-in default: on when a GPU is present, a no-op when none is — see `gpu_devices`.
    #[serde(default)]
    gpu: Option<bool>,
    /// Host toolchains to mirror in, keyed by name (`rbenv`, `rust`, `uv`, `npm`, `nvm`,
    /// `dlang`), each with a mode.
    /// Empty unless a config asks: nothing is mounted by surprise. Merged across drop-ins
    /// like `[mounts]`, so a later file can restate a toolchain at a different mode.
    #[serde(default)]
    toolchains: HashMap<String, ToolchainSpec>,
    /// Variables to set inside the sandbox, name-as-key. See `env_pairs` for why the value
    /// is a plain `String` and why the map is ordered.
    #[serde(default)]
    env: BTreeMap<String, String>,
    /// Host trees to show at a different path inside the sandbox, host path as key — see
    /// `remap.rs`. A `BTreeMap` for the reason `env` is one: resolved order is part of the
    /// tie-break, so it must not depend on TOML map ordering.
    #[serde(default)]
    remap: BTreeMap<String, String>,
}

/// One `[env]` entry, tagged with where it was written.
///
/// The tag exists for the refusal `run::check_name` prints. A project file and the machine's
/// config feed the same list, so without it a `.limes.local.toml` that sets `HOME` is
/// reported as "config sets `HOME`" and sends the reader to a file that says nothing of the
/// kind — the same reason `local.rs` re-phrases `resolve_specs`' errors with the file's path.
#[derive(Debug, PartialEq, Eq)]
pub struct EnvEntry {
    pub name: String,
    pub value: String,
    pub source: String,
}

/// A config `[env]` table as ordered entries.
///
/// **Plain key/value, deliberately.** There is no form here that reaches into the host's own
/// environment: everything limes forwards today is an *oracle* — an agent socket, a broker —
/// never key material, and a `FOO = { host = true }` would be the first mechanism to hand a
/// sandbox a secret it can read and copy. Literals are the useful nine tenths (`RUST_LOG`,
/// a service URL, `CARGO_TERM_COLOR`) and cost nothing to reason about. The value is not
/// expanded either — no `~`, no `$VAR` — so what the file says is what the sandbox gets.
///
/// `BTreeMap`, so a layer's contribution is name-ordered and therefore identical run to run.
/// That matters more than it looks: the environment is compared exactly when joining a
/// running sandbox, and a policy that depended on TOML's map ordering would be one whose
/// diffs came and went.
pub(crate) fn env_pairs(env: &BTreeMap<String, String>, source: &str) -> Vec<EnvEntry> {
    env.iter()
        .map(|(k, v)| EnvEntry { name: k.clone(), value: v.clone(), source: source.to_string() })
        .collect()
}

/// A toolchain's `"ro"` shorthand or `{ mode = "ro", optional = true }` long form —
/// deliberately the same shape as `MountSpec`, since it is the same idea for a named tree.
///
/// `pub(crate)` so `local.rs` can hold one: a project file offers the same two tables as
/// the global config, and reusing the spec types is what keeps the two from drifting into
/// subtly different dialects.
#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum ToolchainSpec {
    Short(ToolchainMode),
    Long {
        mode: ToolchainMode,
        /// Skip silently when the toolchain isn't installed, instead of failing. Off by
        /// default: a toolchain named in config is one you expect to be there, and a silent
        /// skip is how "why is ruby the system one inside?" becomes a debugging session.
        #[serde(default)]
        optional: bool,
    },
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ToolchainMode {
    /// Installed versions/tools visible and runnable, but not mutable from inside.
    Ro,
    /// Also installable from inside — `gem install`, `uv tool install` reach the host tree.
    Rw,
    /// ro base with an ephemeral writable upper: install inside without touching the host.
    /// Parses today but is refused at resolve time until overlay mounts exist.
    Overlay,
}

impl ToolchainMode {
    /// How the mode was spelled in TOML, for the diff a changed project file prints.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            ToolchainMode::Ro => "ro",
            ToolchainMode::Rw => "rw",
            ToolchainMode::Overlay => "overlay",
        }
    }
}

impl ToolchainSpec {
    pub(crate) fn mode(&self) -> ToolchainMode {
        match self {
            ToolchainSpec::Short(m) => *m,
            ToolchainSpec::Long { mode, .. } => *mode,
        }
    }
    fn optional(&self) -> bool {
        matches!(self, ToolchainSpec::Long { optional: true, .. })
    }
}

/// What a known toolchain occupies on disk. `primary` is the presence indicator — its
/// absence is what `optional` guards; the rest are mounted only if they happen to exist,
/// since caches and managed-version dirs are created on first use.
struct Recipe {
    /// The name a config names it by; the table below is keyed on this rather than a
    /// separate map key, so the "known toolchains" an error offers cannot drift from the
    /// ones that actually resolve.
    name: &'static str,
    primary: &'static str,
    /// Mounted at the toolchain's chosen mode.
    install: &'static [&'static str],
    /// Always mounted read-only, whatever the mode. These are the package's own files,
    /// outside `$HOME` and identical on every box with that package — a toolchain has them
    /// only because FHS put its config in `/etc` rather than in `/usr` with the binary.
    /// `rw` is a statement about the *user's* toolchain tree (`gem install` reaching the
    /// host); it must not silently widen into a sandbox that can rewrite how the host
    /// itself compiles.
    system: &'static [&'static str],
    /// Always mounted read-write: a read-only cache is a footgun (uv can't install even
    /// into a writable in-tree venv), not protection, and the versions dir is the thing the
    /// mode is actually guarding.
    cache: &'static [&'static str],
}

/// The recipes limes ships. Adding a toolchain is an entry here plus a mention in the docs;
/// the recipe is layout knowledge (where rbenv/rust/uv live), never a policy about enabling
/// them — nothing mounts unless a config names it.
const RECIPES: &[Recipe] = &[
    Recipe { name: "rbenv", primary: "~/.rbenv", install: &["~/.rbenv"], system: &[], cache: &[] },
    // Presence keys off `~/.cargo`, not `~/.rustup`: a distro-packaged rust arrives through
    // the mirrored `/usr` and leaves only the caches under `$HOME`, and that host is still
    // one worth mirroring. `~/.rustup` is in `install`, so it comes along when it exists and
    // is skipped when it doesn't.
    //
    // Subpaths rather than `~/.cargo` itself, deliberately: the cargo home holds
    // `credentials.toml` — the crates.io API token, key material, which never enters a
    // sandbox — and `hide` cannot carve it back out, being directories-only. What the lists
    // leave out is simply absent inside; `~/.cargo` is then a directory Docker invents on
    // the tmpfs `$HOME`, and its being writable is what lets cargo take its `.package-cache`
    // lock, which then vanishes with the sandbox, as it should.
    Recipe {
        name: "rust",
        primary: "~/.cargo",
        // The toolchains themselves, the shims and `cargo install`ed binaries, the config
        // that decides how a build behaves, and rustup's PATH snippet (which a shell rc file
        // may source, and whose absence is then an error at every login).
        //
        // The last two are the `cargo install` ledger, and they sit here rather than in
        // `cache` on purpose: under `rw` an install from inside would otherwise leave a
        // binary in the host's `~/.cargo/bin` that the host's own `cargo install --list`
        // never learns about — a half-applied write, which is worse than either extreme.
        install: &[
            "~/.rustup",
            "~/.cargo/bin",
            "~/.cargo/config.toml",
            "~/.cargo/env",
            "~/.cargo/.crates.toml",
            "~/.cargo/.crates2.json",
        ],
        system: &[],
        // Cargo cannot build anything against a read-only registry — it extracts sources
        // into it — so this is the same "a ro cache is breakage, not protection" as uv's.
        cache: &["~/.cargo/registry", "~/.cargo/git"],
    },
    Recipe {
        name: "uv",
        primary: "~/.local/bin/uv",
        install: &["~/.local/bin/uv", "~/.local/share/uv"],
        system: &[],
        cache: &["~/.cache/uv"],
    },
    // node's package cache and any global installs. node itself is usually the system one
    // (arriving through the `/usr` mirror), so this is mostly about `~/.npm` -- and above all
    // `~/.npm/_npx`, so an `npx <server>` (an MCP server launched that way) reuses the host's
    // download instead of refetching inside every sandbox. It sits in `cache`, always rw,
    // because npx cannot populate a read-only one; `~/.npm-global` (a user-level `-g` prefix)
    // rides the chosen mode. No auth token lives here -- npm keeps that in `~/.npmrc`, a file
    // this recipe never mounts -- but sharing `~/.npm` rw does let a sandbox write the host's
    // package cache, the same trust already extended to cargo's registry above.
    Recipe {
        name: "npm",
        primary: "~/.npm",
        install: &["~/.npm-global"],
        system: &[],
        cache: &["~/.npm"],
    },
    // nvm's node installs, for a host that uses it rather than the distro's node. Keyed off
    // `~/.nvm`, so it simply skips where node is the system's (npm's cache still comes via the
    // `npm` recipe, which is independent of how node was installed).
    Recipe { name: "nvm", primary: "~/.nvm", install: &["~/.nvm"], system: &[], cache: &[] },
    // D is the one recipe whose missing piece is *not* under `$HOME`. The compilers arrive
    // through the `/usr` mirror and are then inert: `dmd` reads exactly one config path and
    // dies without it (`Error: `object` not found ... config file: /etc/dmd.conf`), and
    // `ldc2` warns then fails the same way. Those files are package data that FHS filed
    // under `/etc` — byte-identical on every box with the package, and pointing only at
    // `/usr`, which limes mirrors same-path, so they work verbatim inside. They sit in
    // `system` rather than `install` so `rw` cannot make the host's compiler config
    // writable from a sandbox. File or directory is not a distinction worth encoding:
    // `/etc/ldc2.conf` is a plain file on some distros and a drop-in directory on Arch, and
    // a `Mount` binds either. `/etc/ldc` and `/var/lib/dub` are the further paths ldc2 and
    // dub search; all of them are skipped where absent.
    //
    // Presence keys off `/etc/dmd.conf` — the path the error message itself names, which
    // makes a skip self-explaining. The known gap is a host with *only* ldc and no dmd:
    // `Recipe` has one presence indicator and D has two disjoint install shapes (distro
    // package, or dlang.org's install.sh under `~/dlang` with the config beside the
    // binary). Such a host gets a silent skip under `optional`; name the paths in
    // `[mounts]` until this grows an any-of primary.
    //
    // `~/.dub` is the `$HOME` half, and always read-write: it holds both the fetched
    // package store and the build cache, and dub cannot resolve, fetch or build against a
    // read-only one — the same "a ro cache is breakage, not protection" as cargo's
    // registry. Note it goes further than cargo's: `~/.dub/cache` holds *linked
    // executables*, so a sandbox writes artifacts a later host-side `dub run` will execute.
    // That is the trust `~/.npm/_npx` already carries, in its sharpest form, and it is what
    // `mode = "overlay"` is for once that exists. Nothing here is key material — dub
    // publishes off git tags and keeps no local token, so unlike `~/.cargo` the whole
    // directory can come along.
    Recipe {
        name: "dlang",
        primary: "/etc/dmd.conf",
        // `~/.dmd.conf` and `~/.ldc/ldc2.conf` are the user's own overrides of the above,
        // and `~/dlang` is where install.sh puts whole toolchains — all three are the
        // user's tree, so they ride the chosen mode.
        install: &["~/.dmd.conf", "~/.ldc", "~/dlang"],
        system: &["/etc/dmd.conf", "/etc/ldc2.conf", "/etc/ldc", "/var/lib/dub"],
        cache: &["~/.dub"],
    },
];

fn recipe(name: &str) -> Option<&'static Recipe> {
    RECIPES.iter().find(|r| r.name == name)
}

/// The known names, for the error a misspelled toolchain gets.
fn known_toolchains() -> String {
    RECIPES.iter().map(|r| r.name).collect::<Vec<_>>().join(", ")
}

/// Standing on/off switches for the credential and socket forwards.
///
/// `Option<bool>` rather than `bool` is load-bearing: it distinguishes "this file says
/// nothing about gpg" from "this file says gpg = false", which is what lets a drop-in and
/// `config.toml` merge field-by-field instead of one clobbering the other wholesale.
/// `None` throughout means "fall back to the built-in default".
#[derive(Deserialize, Default, Clone, Copy)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    pub ssh: Option<bool>,
    pub gpg: Option<bool>,
    /// Forward `S.gpg-agent` rather than `S.gpg-agent.extra`. Defaults to *off*, unlike
    /// every other switch here — see `RunArgs::gpg_unrestricted`.
    pub gpg_unrestricted: Option<bool>,
    pub rosa: Option<bool>,
    pub docker: Option<bool>,
}

impl Forward {
    /// Overlay `other` onto `self`: every `Some` in `other` wins, every `None` leaves the
    /// earlier value standing.
    fn merge(&mut self, other: Forward) {
        self.ssh = other.ssh.or(self.ssh);
        self.gpg = other.gpg.or(self.gpg);
        self.gpg_unrestricted = other.gpg_unrestricted.or(self.gpg_unrestricted);
        self.rosa = other.rosa.or(self.rosa);
        self.docker = other.docker.or(self.docker);
    }
}

/// `"ro"` shorthand or the `{ mode = "ro", … }` long form. The bare-string form stays
/// valid forever; the table carries optional per-path behaviour.
///
/// `pub(crate)` for the same reason `ToolchainSpec` is — see there.
#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum MountSpec {
    Short(Mode),
    Long {
        mode: Mode,
        /// `"parent"`: the key is a symlink — recreate it inside and mount its target's
        /// parent dir (so siblings, e.g. zsh `plugins/`, come along).
        #[serde(default)]
        link: Option<Link>,
        /// Skip silently if the path doesn't exist, instead of hard-failing.
        /// Redundant with `mode = "hide"`, which is always optional; harmless there.
        #[serde(default)]
        optional: bool,
    },
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Mode {
    Ro,
    Rw,
    /// Shadow the path with an empty dir. Subtractive: the point is to punch a hole in a
    /// broader mount (`~/.config` ro, minus the credential dirs inside it).
    Hide,
}

impl Mode {
    /// How the mode was spelled in TOML, for the diff a changed project file prints.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Mode::Ro => "ro",
            Mode::Rw => "rw",
            Mode::Hide => "hide",
        }
    }
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Link {
    Parent,
}

impl MountSpec {
    pub(crate) fn mode(&self) -> Mode {
        match self {
            MountSpec::Short(m) => *m,
            MountSpec::Long { mode, .. } => *mode,
        }
    }
    fn link(&self) -> Option<Link> {
        match self {
            MountSpec::Long { link, .. } => *link,
            _ => None,
        }
    }
    fn optional(&self) -> bool {
        matches!(self, MountSpec::Long { optional: true, .. })
    }
}

/// A symlink to (re)create inside the sandbox, mirroring the host.
pub struct SymlinkSpec {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub link: PathBuf,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub target: PathBuf,
}

/// Mounts, symlinks and environment a config asks for.
pub struct Resolved {
    pub mounts: Vec<Mount>,
    pub symlinks: Vec<SymlinkSpec>,
    /// `[env]`, name-ordered. Carried here rather than fetched through a separate accessor
    /// so the global config and a project file contribute it through one path, in the one
    /// place that already encodes which of them wins.
    pub env: Vec<EnvEntry>,
    /// `[remap]` entries, least-to-most specific layer — `remap::select` breaks a tie
    /// last-wins on that order.
    pub remaps: Vec<remap::Entry>,
}

impl Resolved {
    /// Nothing at all — the shape `--no-local` and an empty backend both need.
    pub fn empty() -> Self {
        Resolved { mounts: Vec::new(), symlinks: Vec::new(), env: Vec::new(), remaps: Vec::new() }
    }
}

/// Merge `config.toml` with every `config.d/*.toml`, or `None` if none exist.
/// Drop-ins are applied filename-sorted first, then `config.toml`, so the hand-written
/// file wins on a key collision. Parse/IO errors hard-fail with the file path.
pub fn load(ctx: &Context) -> Result<Option<Config>> {
    let mut merged: HashMap<String, MountSpec> = HashMap::new();
    let mut forward = Forward::default();
    let mut hostname_suffix: Option<String> = None;
    let mut data_root: Option<String> = None;
    let mut system_gitconfig: Option<bool> = None;
    let mut host_network: Option<bool> = None;
    let mut gpu: Option<bool> = None;
    let mut toolchains: HashMap<String, ToolchainSpec> = HashMap::new();
    let mut env: BTreeMap<String, String> = BTreeMap::new();
    let mut remap: BTreeMap<String, String> = BTreeMap::new();
    let mut found = false;

    if let Ok(entries) = std::fs::read_dir(ctx.config_d_dir()) {
        let mut files: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "toml"))
            .collect();
        files.sort();
        for f in files {
            let cfg = parse(&f)?;
            merged.extend(cfg.mounts);
            forward.merge(cfg.forward);
            hostname_suffix = cfg.hostname_suffix.or(hostname_suffix);
            data_root = cfg.data_root.or(data_root);
            system_gitconfig = cfg.system_gitconfig.or(system_gitconfig);
            host_network = cfg.host_network.or(host_network);
            gpu = cfg.gpu.or(gpu);
            toolchains.extend(cfg.toolchains);
            env.extend(cfg.env);
            remap.extend(cfg.remap);
            found = true;
        }
    }
    if let Some(cfg) = parse_optional(&ctx.config_file())? {
        merged.extend(cfg.mounts);
        forward.merge(cfg.forward);
        hostname_suffix = cfg.hostname_suffix.or(hostname_suffix);
        data_root = cfg.data_root.or(data_root);
        system_gitconfig = cfg.system_gitconfig.or(system_gitconfig);
        host_network = cfg.host_network.or(host_network);
        gpu = cfg.gpu.or(gpu);
        toolchains.extend(cfg.toolchains);
        env.extend(cfg.env);
        remap.extend(cfg.remap);
        found = true;
    }

    Ok(found.then_some(Config {
        mounts: merged,
        forward,
        hostname_suffix,
        data_root,
        system_gitconfig,
        host_network,
        gpu,
        toolchains,
        env,
        remap,
    }))
}

fn parse(path: &Path) -> Result<Config> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

fn parse_optional(path: &Path) -> Result<Option<Config>> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            Ok(Some(toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

impl Config {
    /// The standing forward switches, for `forward::Forwards::resolve` to layer CLI over.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn forward(&self) -> Forward {
        self.forward
    }

    /// The standing hostname suffix, for the CLI flag to override.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn hostname_suffix(&self) -> Option<&str> {
        self.hostname_suffix.as_deref()
    }

    /// The standing system-gitconfig switch, for the CLI flag pair to override.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn system_gitconfig(&self) -> Option<bool> {
        self.system_gitconfig
    }

    /// The standing host-network switch, for the CLI flag pair to override.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn host_network(&self) -> Option<bool> {
        self.host_network
    }

    /// The standing GPU switch, for the CLI flag pair to override.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn gpu(&self) -> Option<bool> {
        self.gpu
    }

    /// The configured data-root, expanded. Absolute is required: the path is written into
    /// a systemd unit, which has no working directory to resolve it against, so a relative
    /// value would land somewhere neither of us intended.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn data_root(&self) -> Result<Option<PathBuf>> {
        let Some(raw) = self.data_root.as_deref() else { return Ok(None) };
        let expanded = shellexpand::full(raw)
            .with_context(|| format!("expanding config `data_root = \"{raw}\"`"))?;
        let path = PathBuf::from(expanded.as_ref());
        if !path.is_absolute() {
            bail!("config `data_root = \"{raw}\"` must be an absolute path");
        }
        Ok(Some(path))
    }

    /// Turn config entries into mounts (+ symlinks to recreate) and the `[env]` pairs.
    /// Missing paths hard-fail unless `optional`, matching CLI `--ro`/`--rw`.
    pub fn resolve(&self) -> Result<Resolved> {
        // `None`: the global config has no directory a relative path could sensibly mean,
        // so it keeps its long-standing behaviour of leaving one to the OS. Project files
        // pass their own directory — see `resolve_specs`.
        let mut r = resolve_specs(&self.mounts, &self.toolchains, None)?;
        r.env = env_pairs(&self.env, "config");
        r.remaps = remap::entries(&self.remap, None, "config")?;
        Ok(r)
    }
}

/// Expand `~`/`$VAR` in a config path, resolving a relative result against `base`.
///
/// `base` is `Some` only for project files (`local.rs`), where `"../support/thing" = "rw"`
/// is the natural thing to write and has to mean "next to *this file*" — not next to the
/// cwd, which varies with whichever subdirectory `lim` happened to be run from.
pub(crate) fn expand(raw: &str, base: Option<&Path>) -> Result<PathBuf> {
    let expanded =
        shellexpand::full(raw).with_context(|| format!("expanding config mount path `{raw}`"))?;
    let path = PathBuf::from(expanded.as_ref());
    Ok(match base {
        Some(dir) if path.is_relative() => dir.join(path),
        _ => path,
    })
}

/// Turn a `[mounts]` + `[toolchains]` pair into mounts and symlinks.
///
/// Shared by the global config and by project files, deliberately: `hide`'s existence
/// rules, `link = "parent"`, `optional`, and the toolchain `RECIPES` all behave identically
/// in both because there is exactly one implementation of them. Two copies would drift, and
/// the drift would be silent — a `hide` that quietly stopped being optional in one of them
/// looks like nothing at all.
pub(crate) fn resolve_specs(
    mount_specs: &HashMap<String, MountSpec>,
    toolchains: &HashMap<String, ToolchainSpec>,
    base: Option<&Path>,
) -> Result<Resolved> {
    let mut mounts = Vec::new();
    let mut symlinks = Vec::new();

    for (raw, spec) in mount_specs {
        let path = expand(raw, base)?;
        let mode = spec.mode();

        // `hide` has no host source to bind, so it resolves on its own terms: a
        // missing path is a silent no-op (nothing to shadow), and a file is a hard
        // error rather than a mount that quietly fails to hide anything.
        if mode == Mode::Hide {
            if spec.link().is_some() {
                bail!(
                    "config mount `{raw}`: link=\"parent\" cannot combine with \
                     mode=\"hide\" — it would hide the symlink target's parent dir"
                );
            }
            if let Some((p, mode)) = mounts::resolve_hide(&path)? {
                mounts.push(Mount::hide(p, mode));
            }
            continue;
        }

        match spec.link() {
            Some(Link::Parent) => {
                let is_symlink = std::fs::symlink_metadata(&path)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false);
                if !is_symlink {
                    if spec.optional() && !path.exists() {
                        continue;
                    }
                    bail!(
                        "config mount `{raw}`: link=\"parent\" requires a symlink, but {} is {}",
                        path.display(),
                        if path.exists() { "not one" } else { "missing" }
                    );
                }
                let target = std::fs::canonicalize(&path)
                    .with_context(|| format!("resolving symlink `{raw}`"))?;
                let parent = target
                    .parent()
                    .ok_or_else(|| anyhow!("config mount `{raw}`: target has no parent dir"))?
                    .to_path_buf();
                symlinks.push(SymlinkSpec { link: path, target });
                mounts.push(mount(mode, parent));
            }
            None => {
                if spec.optional() && !path.exists() {
                    continue;
                }
                mounts.push(mount(mode, mounts::canonicalize(&path)?));
            }
        }
    }

    resolve_toolchains(toolchains, &mut mounts)?;
    // `[env]` is not resolved here: it needs no filesystem and no `base`, so each caller
    // attaches its own rather than threading a third map through a function whose whole
    // subject is paths.
    Ok(Resolved { mounts, symlinks, env: Vec::new(), remaps: Vec::new() })
}

/// Append the mounts for every enabled toolchain. Same tier as `[mounts]`, so it rides
/// the same dedupe/sort and an explicit `--ro`/`--rw` still wins.
///
/// No `base`: every recipe path is either `~`-anchored or absolute (`dlang`'s `/etc`
/// config), so there is no relative path here for a project file's directory to mean
/// anything to.
fn resolve_toolchains(
    toolchains: &HashMap<String, ToolchainSpec>,
    mounts: &mut Vec<Mount>,
) -> Result<()> {
    let expand = |raw: &str| -> Result<PathBuf> {
        Ok(PathBuf::from(
            shellexpand::full(raw)
                .with_context(|| format!("expanding toolchain path `{raw}`"))?
                .into_owned(),
        ))
    };

    for (name, spec) in toolchains {
        let Some(r) = recipe(name) else {
            bail!("unknown toolchain `{name}` (known: {})", known_toolchains());
        };
        let mode = match spec.mode() {
            ToolchainMode::Ro => Mode::Ro,
            ToolchainMode::Rw => Mode::Rw,
            ToolchainMode::Overlay => bail!(
                "toolchain `{name}`: mode \"overlay\" is not implemented yet — use \
                     \"ro\" or \"rw\""
            ),
        };

        // Presence is the primary path. Absent + optional is a silent skip; absent and
        // not optional is the loud failure the user asked for -- a toolchain named in
        // config is one you meant to have, and quietly falling back to the system copy
        // is the confusing outcome.
        let primary = expand(r.primary)?;
        if !primary.exists() {
            if spec.optional() {
                continue;
            }
            bail!(
                "toolchain `{name}` is enabled but not installed ({} is missing) — \
                     mark it `{{ mode = \"{}\", optional = true }}` to skip when absent",
                primary.display(),
                if mode == Mode::Rw { "rw" } else { "ro" }
            );
        }

        // Everything present is mounted; a missing cache/version dir is skipped, not an
        // error -- those are created on first use, so a fresh install lacks them.
        for raw in r.install {
            let path = expand(raw)?;
            if path.exists() {
                mounts.push(mount(mode, mounts::canonicalize(&path)?));
            }
        }
        // Read-only whatever the mode: see `Recipe::system`. Pushed before `cache` for the
        // same reason the whole list is ordered least-to-most explicit — nothing here
        // overlaps a cache path today, and if one ever did the writable side should win.
        for raw in r.system {
            let path = expand(raw)?;
            if path.exists() {
                mounts.push(Mount::ro(mounts::canonicalize(&path)?));
            }
        }
        for raw in r.cache {
            let path = expand(raw)?;
            if path.exists() {
                mounts.push(Mount::rw(mounts::canonicalize(&path)?));
            }
        }
    }
    Ok(())
}

/// The two modes that are host binds. `Hide` never reaches here — it short-circuits
/// earlier in `resolve_specs`, because it has no host source and its own existence rules.
fn mount(mode: Mode, path: PathBuf) -> Mount {
    match mode {
        Mode::Ro => Mount::ro(path),
        Mode::Rw => Mount::rw(path),
        Mode::Hide => unreachable!("hide is resolved before this point"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_str(s: &str) -> Config {
        toml::from_str(s).expect("valid config")
    }

    #[test]
    fn forward_defaults_to_all_unset() {
        let c = parse_str("[mounts]\n");
        assert_eq!(c.forward.gpg, None);
        assert_eq!(c.forward.rosa, None);
    }

    #[test]
    fn forward_parses_booleans() {
        let c = parse_str("[forward]\ngpg = false\nrosa = true\n");
        assert_eq!(c.forward.gpg, Some(false));
        assert_eq!(c.forward.rosa, Some(true));
        assert_eq!(c.forward.ssh, None, "unmentioned keys stay unset");
    }

    /// A typo in a forward name must not silently do nothing — `deny_unknown_fields`
    /// turns it into a parse error naming the file.
    #[test]
    fn forward_rejects_unknown_key() {
        assert!(toml::from_str::<Config>("[forward]\ngpgg = false\n").is_err());
    }

    /// The `untagged` MountSpec is what gives a new mode both spellings for free; assert
    /// it, since nothing else would notice if the shorthand quietly stopped parsing.
    #[test]
    fn hide_parses_in_both_forms() {
        let c = parse_str("[mounts]\n\"/a\" = \"hide\"\n\"/b\" = { mode = \"hide\" }\n");
        assert_eq!(c.mounts["/a"].mode(), Mode::Hide);
        assert_eq!(c.mounts["/b"].mode(), Mode::Hide);
    }

    /// `link = "parent"` mounts the *target's parent dir*, so combining it with `hide`
    /// would hide a directory the user never named. Refuse rather than surprise.
    #[test]
    fn hide_rejects_link_parent() {
        let c = parse_str("[mounts]\n\"/a\" = { mode = \"hide\", link = \"parent\" }\n");
        let err = c.resolve().map(|_| ()).expect_err("hide + link must not resolve");
        assert!(err.to_string().contains("cannot combine"), "got: {err}");
    }

    #[test]
    fn unknown_toolchain_is_rejected() {
        let c = parse_str("[toolchains]\nnope = \"ro\"\n");
        let err = c.resolve().map(|_| ()).expect_err("unknown toolchain must fail");
        assert!(err.to_string().contains("unknown toolchain"), "got: {err}");
    }

    /// The "known:" list is derived from `RECIPES`, so a recipe added without a matching
    /// error-message edit still names itself. Asserted on `rust`, the newest entry.
    #[test]
    fn unknown_toolchain_message_lists_rust() {
        let c = parse_str("[toolchains]\nnope = \"ro\"\n");
        let err = c.resolve().map(|_| ()).expect_err("unknown toolchain must fail");
        assert!(err.to_string().contains("rust"), "got: {err}");
    }

    /// `~/.cargo` holds `credentials.toml` — the crates.io API token — which is why the rust
    /// recipe enumerates subpaths instead of mounting the cargo home. Collapsing it to the
    /// one obvious mount would carry the token into every sandbox and nothing else would
    /// notice, so pin it here.
    #[test]
    fn rust_recipe_never_carries_the_crates_io_token() {
        let r = recipe("rust").expect("rust recipe must exist");
        for p in r.install.iter().chain(r.cache) {
            assert_ne!(*p, "~/.cargo", "mounting the cargo home brings credentials.toml in");
            assert!(!p.contains("credentials"), "{p} is key material");
        }
    }

    /// `system` is the "read-only whatever the mode" list, and two things hold it up: the
    /// paths are outside `$HOME` (so `rw`, which is about the user's own toolchain tree,
    /// has no business reaching them), and none is *also* in `install`, which would mount
    /// it a second time at the chosen mode. The second mount would not even be visible as
    /// a conflict — `dedupe` is last-wins and the two loops could be reordered by someone
    /// with no reason to suspect the order was load-bearing.
    #[test]
    fn system_paths_are_outside_home_and_never_remounted() {
        for r in RECIPES {
            for p in r.system {
                assert!(p.starts_with('/'), "{}: `{p}` is not an absolute system path", r.name);
                assert!(!r.install.contains(p), "{}: `{p}` is in install too — rw wins", r.name);
                assert!(!r.cache.contains(p), "{}: `{p}` is in cache too — rw wins", r.name);
            }
        }
    }

    /// The `dlang` recipe is the first with absolute paths in it, so resolving it exercises
    /// `expand` on something that is not `~`-anchored. Present or absent on the test
    /// machine, the answer is `Ok` — same contract as the rust case above.
    #[test]
    fn optional_dlang_resolves_either_way() {
        let c = parse_str("[toolchains]\ndlang = { mode = \"rw\", optional = true }\n");
        assert!(c.resolve().is_ok(), "optional toolchain must resolve on any host");
    }

    /// Resolving an optional toolchain must not depend on what the test machine has
    /// installed — present, it mounts; absent, it skips. Either way, `Ok`.
    #[test]
    fn optional_rust_resolves_either_way() {
        let c = parse_str("[toolchains]\nrust = { mode = \"ro\", optional = true }\n");
        assert!(c.resolve().is_ok(), "optional toolchain must resolve on any host");
    }

    #[test]
    fn overlay_mode_is_refused_for_now() {
        let c = parse_str("[toolchains]\nuv = { mode = \"overlay\" }\n");
        let err = c.resolve().map(|_| ()).expect_err("overlay must fail until implemented");
        assert!(err.to_string().contains("overlay"), "got: {err}");
    }

    /// Presence keys off the primary path. A toolchain named non-optional whose primary is
    /// absent must fail loudly rather than silently leaving the sandbox on the system copy.
    #[test]
    fn non_optional_missing_toolchain_fails_loud() {
        // `~` expands to $HOME; point it somewhere with no toolchains so the primary path
        // cannot exist, without depending on the test machine's real home.
        let prev = std::env::var_os("HOME");
        // SAFETY: single-threaded test; restored below.
        unsafe { std::env::set_var("HOME", "/nonexistent-limes-test-home") };
        let c = parse_str("[toolchains]\nrbenv = \"ro\"\n");
        let res = c.resolve().map(|_| ());
        match prev {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        let err = res.expect_err("missing non-optional toolchain must fail");
        assert!(err.to_string().contains("not installed"), "got: {err}");
    }

    /// Plain key/value, and name-as-key so a variable cannot be listed twice. `resolve`
    /// carries it through unchanged — no `~`, no `$VAR`: what the file says is what the
    /// sandbox gets.
    #[test]
    fn env_is_verbatim_key_value() {
        let c = parse_str("[env]\nRUST_LOG = \"debug\"\nARCESSE_URL = \"http://10.0.0.1/\"\n");
        let named: Vec<(String, String)> =
            c.resolve().unwrap().env.into_iter().map(|e| (e.name, e.value)).collect();
        assert_eq!(
            named,
            vec![
                ("ARCESSE_URL".to_string(), "http://10.0.0.1/".to_string()),
                ("RUST_LOG".to_string(), "debug".to_string()),
            ],
            "name-ordered, so one layer's contribution is identical run to run"
        );
    }

    /// A non-string value is a parse error rather than a coercion. `[env]` is deliberately
    /// dumb — the sandbox environment is a map of strings, and quietly rendering `8080` as
    /// `"8080"` would be the first step toward a value language.
    #[test]
    fn env_refuses_a_non_string_value() {
        assert!(toml::from_str::<Config>("[env]\nPORT = 8080\n").is_err());
    }

    /// The drop-in merge, for `[env]`: whole-key last-wins like `[mounts]`, which the
    /// name-as-key gets for free — no field-by-field `Option` dance, because unlike
    /// `[forward]` there is no shared struct for one file to clobber another's keys in.
    #[test]
    fn env_merges_per_key_across_files() {
        let mut merged = parse_str("[env]\nA = \"1\"\nB = \"2\"\n").env;
        merged.extend(parse_str("[env]\nA = \"overridden\"\n").env);
        assert_eq!(merged["A"], "overridden", "config.toml wins over the drop-in");
        assert_eq!(merged["B"], "2", "an untouched key survives");
    }

    /// The drop-in merge: `config.toml` is applied last and wins, but only on the keys it
    /// actually names — everything else a drop-in set must survive.
    #[test]
    fn later_file_wins_per_field() {
        let mut f = parse_str("[forward]\ngpg = false\nrosa = false\n").forward;
        f.merge(parse_str("[forward]\ngpg = true\n").forward);
        assert_eq!(f.gpg, Some(true), "config.toml overrides the drop-in");
        assert_eq!(f.rosa, Some(false), "untouched key survives the merge");
        assert_eq!(f.ssh, None);
    }
}
