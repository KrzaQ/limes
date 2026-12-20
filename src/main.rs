//! limes / `lim` — a host-mirroring sandbox.
//!
//! Runs `zsh` (or any command) inside a container that mirrors the host userland
//! read-only, carves explicit read-write holes, and talks only to a dedicated
//! rootless Docker daemon. See `README.md` for the design and threat model.

mod agents;
mod config;
mod context;
mod doctor;
mod local;
mod mounts;
mod remap;
mod run;
mod trust;
mod util;

// The container backend. On macOS there is no daemon, no image and no container object,
// so these have nothing to manage — see `MACOS-BACKEND.md`.
#[cfg(target_os = "linux")]
mod bootstrap;
#[cfg(target_os = "linux")]
mod docker;
// The label-injecting Docker API proxy, run inside the sandbox as a hidden subcommand.
#[cfg(target_os = "linux")]
mod docker_proxy;
#[cfg(target_os = "linux")]
mod passthrough;
#[cfg(target_os = "linux")]
mod policy;
#[cfg(target_os = "linux")]
mod sandbox;
#[cfg(target_os = "linux")]
mod status;

// The Seatbelt backend. Compiled everywhere on purpose: profile generation is pure string
// work, so keeping it off the cfg gate means its tests run in the Linux dev loop too.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod seatbelt;

// Makes container uid 0 present as the invoking user. Only the Linux backend needs it —
// macOS has no uid translation to undo — but it is pure string work, so it stays compiled
// and tested everywhere for the same reason `seatbelt` does.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod identity;

// Forward resolution is shared; only the docker `-v` emission is Linux-shaped.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod forward;

// The public half of ssh's configuration, which the forwarded agent is useless without.
// macOS needs none of it — the host's own `~/.ssh` is simply still there — but the rule is
// pure path work, so it stays compiled and tested everywhere like `forward` above.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod ssh;

use std::path::PathBuf;

use anyhow::Result;
#[cfg(not(target_os = "linux"))]
use anyhow::bail;
use clap::{Args, Parser, Subcommand};

use context::Context;

/// Crate version plus the git commit it was built from (see `build.rs`), so `lim --version`
/// pins the exact build — the one a sandbox mounts in as `/limes/lim`.
const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (", env!("LIMES_GIT"), ")");

#[derive(Parser)]
#[command(name = "lim", version = VERSION, about = "A host-mirroring sandbox for agents and dev commands")]
#[command(args_conflicts_with_subcommands = true)]
struct Cli {
    /// Default action (bare `lim`) is `run` — these flags apply to it.
    #[command(flatten)]
    run: RunArgs,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run zsh (or CMD) in a fresh sandbox [default]
    Run(RunArgs),
    /// One-time host setup: rootless daemon + image
    Bootstrap(BootstrapArgs),
    /// Report installation health
    Doctor,
    /// Approve the `.limes.local.toml` project files a sandbox may obey
    Trust {
        #[command(subcommand)]
        action: Option<TrustAction>,
    },
    /// List running limes sandboxes
    #[command(alias = "ps")]
    Status,
    /// Pass a command through to the limes daemon: `lim docker ps`
    Docker {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Pass a command through to `docker compose` on the limes daemon
    Compose {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Open a second shell into a running sandbox
    Exec {
        /// Container name or id (see `lim status`)
        instance: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    /// Stop running sandboxes
    Stop {
        /// Stop all running limes sandboxes
        #[arg(long)]
        all: bool,
        /// Container names or ids to stop
        instances: Vec<String>,
    },
    /// Reclaim space on the limes daemon (safe: dedicated data-root)
    Prune {
        /// Do not prompt for confirmation
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Build (or rebuild) the limes image
    Build {
        /// Build without the layer cache
        #[arg(long)]
        no_cache: bool,
    },
    /// Internal: the in-sandbox Docker API proxy that stamps `limes.owner` onto containers a
    /// sandbox creates, so teardown can reap them. Not for direct use — `lim run` launches it
    /// inside the container (see `docker_proxy`).
    #[command(name = "__docker-proxy", hide = true)]
    DockerProxy {
        /// The real limes daemon socket to forward to (mounted in at a hidden path).
        #[arg(long)]
        upstream: PathBuf,
        /// The socket to listen on, which the sandbox's `DOCKER_HOST` points at.
        #[arg(long)]
        listen: PathBuf,
        /// The owning sandbox name, written as the `limes.owner` label value.
        #[arg(long)]
        owner: String,
    },
}

/// The four verbs over the approval store. A noun-verb pair rather than four flat
/// subcommands so that `lim trust --help` shows the whole lifecycle in one place — which is
/// where someone who has just hit their first refusal will look.
#[derive(Subcommand, Clone)]
pub enum TrustAction {
    /// Write a starter .limes.local.toml here (it still needs `lim trust add`)
    Init,
    /// Approve the project files in effect here
    Add {
        /// Where to add git's ignore rule for .limes.local.toml, without being asked
        #[arg(long, value_name = "WHERE")]
        ignore: Option<IgnoreTarget>,
    },
    /// Show what is approved [default]
    List {
        /// Every record in the store, not just this tree's
        #[arg(long)]
        all: bool,
    },
    /// Withdraw approval
    Revoke {
        /// Paths to withdraw (default: the project files in effect here)
        paths: Vec<PathBuf>,
    },
}

/// Where `lim trust add` may put git's ignore rule.
#[derive(clap::ValueEnum, Clone, Copy, PartialEq, Eq)]
pub enum IgnoreTarget {
    /// core.excludesFile — every repo on this machine
    Global,
    /// .gitignore — this repo, shared with everyone who clones it
    Gitignore,
    /// .git/info/exclude — this repo, only for you
    Exclude,
    /// Leave git alone
    None,
}

impl Commands {
    /// Subcommand name, for the Linux-only diagnostic on other platforms.
    #[cfg(not(target_os = "linux"))]
    fn name(&self) -> &'static str {
        match self {
            Commands::Run(_) => "run",
            Commands::Bootstrap(_) => "bootstrap",
            Commands::Doctor => "doctor",
            Commands::Trust { .. } => "trust",
            Commands::Status => "status",
            Commands::Docker { .. } => "docker",
            Commands::Compose { .. } => "compose",
            Commands::Exec { .. } => "exec",
            Commands::Stop { .. } => "stop",
            Commands::Prune { .. } => "prune",
            Commands::Build { .. } => "build",
            Commands::DockerProxy { .. } => "__docker-proxy",
        }
    }
}

#[derive(Args, Clone)]
pub struct RunArgs {
    /// Mount PATH read-only (same path inside), repeatable
    #[arg(long = "ro", value_name = "PATH")]
    pub ro: Vec<PathBuf>,
    /// Mount PATH read-write (same path inside), repeatable
    #[arg(long = "rw", value_name = "PATH")]
    pub rw: Vec<PathBuf>,
    /// Shadow PATH with an empty dir, hiding the host's contents, repeatable
    #[arg(long = "hide", value_name = "PATH")]
    pub hide: Vec<PathBuf>,
    /// Print the assembled `docker run` and exit without running it
    #[arg(long)]
    pub dry_run: bool,
    /// Pass an environment variable through (NAME=VALUE or NAME), repeatable
    #[arg(short = 'e', long = "env", value_name = "ENV")]
    pub env: Vec<String>,
    /// Name for the sandbox container (default: derived from workspace)
    #[arg(long)]
    pub name: Option<String>,
    /// Suffix the sandbox hostname (default: the host's own hostname, verbatim)
    #[arg(long = "hostname-suffix", value_name = "SUFFIX")]
    pub hostname_suffix: Option<String>,
    /// Do not auto-detect and mount any host agents
    #[arg(long)]
    pub no_agents: bool,
    /// Do not auto-detect and mount host claude
    #[arg(long)]
    pub no_claude: bool,
    /// Do not auto-detect and mount host opencode
    #[arg(long)]
    pub no_opencode: bool,
    /// Do not auto-detect and mount host cursor-agent
    #[arg(long)]
    pub no_cursor: bool,
    /// Do not auto-detect and mount host pi
    #[arg(long)]
    pub no_pi: bool,
    /// Ignore ~/.config/limes/config.toml for this run
    #[arg(long)]
    pub no_config: bool,
    // Its own flag rather than a widening of `--no-config`: the two name different files
    // with different trust stories, and "ignore the machine's settings" and "ignore this
    // project's" are separately useful things to want.
    /// Ignore any .limes.local.toml project files for this run
    #[arg(long)]
    pub no_local: bool,

    // Credential/socket forwards. Each is on by default and settable standing in config
    // `[forward]`; the paired flags let one run override config either way, so a standing
    // `gpg = false` is still escapable with `--gpg`.
    /// Forward the SSH agent socket (default)
    #[arg(long = "ssh", overrides_with = "no_ssh")]
    pub ssh: bool,
    /// Do not forward the SSH agent socket
    #[arg(long = "no-ssh", overrides_with = "ssh")]
    pub no_ssh: bool,
    /// Forward the GPG extra (restricted) agent socket (default)
    #[arg(long = "gpg", overrides_with = "no_gpg")]
    pub gpg: bool,
    /// Do not forward the GPG agent socket
    #[arg(long = "no-gpg", overrides_with = "gpg")]
    pub no_gpg: bool,
    // Off by default, unlike the forwards around it: the restricted socket is the one
    // that keeps a sandbox from using your key without asking, so trading that away has
    // to be something you said, not something you got.
    /// Forward the *unrestricted* GPG agent socket, so a cached key signs without a
    /// per-use confirmation
    #[arg(long = "gpg-unrestricted", overrides_with = "no_gpg_unrestricted")]
    pub gpg_unrestricted: bool,
    /// Forward the restricted GPG socket, which confirms every key use (default)
    #[arg(long = "no-gpg-unrestricted", overrides_with = "gpg_unrestricted")]
    pub no_gpg_unrestricted: bool,
    /// Forward the rosa secret-broker socket and client (default)
    #[arg(long = "rosa", overrides_with = "no_rosa")]
    pub rosa: bool,
    /// Do not forward the rosa secret broker
    #[arg(long = "no-rosa", overrides_with = "rosa")]
    pub no_rosa: bool,
    /// Forward the limes docker socket (default)
    #[arg(long = "docker", overrides_with = "no_docker")]
    pub docker: bool,
    /// Do not forward the limes docker socket
    #[arg(long = "no-docker", overrides_with = "docker")]
    pub no_docker: bool,

    // The sandbox is a container on limes' rootless daemon; on the default bridge it can
    // reach sibling containers by IP but not host-published ports. `--network host` (the
    // rootlesskit namespace, not the real host) reaches both. Default on; pair lets a run
    // opt back into bridge isolation. Resolves like the forwards above.
    /// Give the sandbox the host network, so host-published ports are reachable (default)
    #[arg(long = "host-network", overrides_with = "no_host_network")]
    pub host_network: bool,
    /// Put the sandbox on the default bridge instead of the host network
    #[arg(long = "no-host-network", overrides_with = "host_network")]
    pub no_host_network: bool,

    // Pass the GPU in: DRM render nodes (/dev/dri/renderD*) plus /dev/nvidia* when present.
    // On by default *when a GPU is present* -- it is a no-op on a machine with none, so the
    // default costs nothing there. Card/modeset nodes are deliberately excluded; render
    // nodes are the unprivileged compute interface and are all a sandbox needs.
    /// Pass the GPU (DRM render nodes + /dev/nvidia*) into the sandbox (default when present)
    #[arg(long = "gpu", overrides_with = "no_gpu")]
    pub gpu: bool,
    /// Do not pass any GPU device into the sandbox
    #[arg(long = "no-gpu", overrides_with = "gpu")]
    pub no_gpu: bool,

    // Named for git's *system* config tier, not for `~/.gitconfig` — which is mounted
    // read-only either way, and which overrides this. Resolves like the forwards above.
    /// Give the sandbox a system gitconfig setting core.checkStat=minimal (default)
    #[arg(long = "system-gitconfig", overrides_with = "no_system_gitconfig")]
    pub system_gitconfig: bool,
    /// Do not generate a system gitconfig for the sandbox
    #[arg(long = "no-system-gitconfig", overrides_with = "system_gitconfig")]
    pub no_system_gitconfig: bool,
    /// Command to run in the sandbox (default: an interactive login zsh)
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub cmd: Vec<String>,
}

#[derive(Args)]
pub struct BootstrapArgs {
    /// Show what would be done without changing anything
    #[arg(long)]
    pub dry_run: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let ctx = Context::detect()?;

    match cli.command {
        None => run::run(&ctx, &cli.run),
        Some(Commands::Run(args)) => run::run(&ctx, &args),
        Some(Commands::Doctor) => doctor::doctor(&ctx),
        // Not in the Linux-only group below: this manages files, not containers, and it has
        // to work wherever `lim run` does. Bare `lim trust` lists rather than approving —
        // the command typed reflexively after a refusal must show, never grant.
        Some(Commands::Trust { action }) => {
            trust::command(&ctx, action.unwrap_or(TrustAction::List { all: false }))
        }

        #[cfg(target_os = "linux")]
        Some(Commands::Bootstrap(args)) => bootstrap::bootstrap(&ctx, &args),
        #[cfg(target_os = "linux")]
        Some(Commands::Status) => status::status(&ctx),
        #[cfg(target_os = "linux")]
        Some(Commands::Docker { args }) => passthrough::docker(&ctx, &args),
        #[cfg(target_os = "linux")]
        Some(Commands::Compose { args }) => passthrough::compose(&ctx, &args),
        #[cfg(target_os = "linux")]
        Some(Commands::Exec { instance, cmd }) => passthrough::exec(&ctx, &instance, &cmd),
        #[cfg(target_os = "linux")]
        Some(Commands::Stop { all, instances }) => passthrough::stop(&ctx, all, &instances),
        #[cfg(target_os = "linux")]
        Some(Commands::Prune { force }) => passthrough::prune(&ctx, force),
        #[cfg(target_os = "linux")]
        Some(Commands::Build { no_cache }) => bootstrap::build(&ctx, no_cache),
        #[cfg(target_os = "linux")]
        Some(Commands::DockerProxy { upstream, listen, owner }) => {
            docker_proxy::serve(&listen, &upstream, &owner)
        }

        // The CLI surface stays identical across platforms so `--help` and the docs don't
        // fork, but these subcommands manage Docker objects and a rootless daemon, neither
        // of which exists under Seatbelt. Failing loudly is the point: the design notes
        // specifically warn against letting `lim status` silently return nothing here.
        #[cfg(not(target_os = "linux"))]
        Some(other) => bail!(
            "`lim {}` is Linux-only — the macOS backend is Seatbelt, not containers, so there \
             is no daemon, image or container object to manage.\n  \
             `lim` and `lim run` work; `lim doctor` reports what this platform does and \
             doesn't enforce.",
            other.name()
        ),
    }
}
