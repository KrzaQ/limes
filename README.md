# limes

A host-mirroring sandbox for running coding agents (Claude Code, opencode, cursor, pi) and dev
commands. `limes` drops you into `zsh` inside a container that **mirrors your host
userland read-only**, carves out **explicit read-write holes**, and talks only to a
**dedicated rootless Docker daemon**. The command is `lim`.

The name is Latin *limes* — the fortified Roman frontier, and the root of the word
*limit*.

## Threat model

`limes` confines **inadvertent** damage: an agent running `rm -rf` outside the
workspace, reading `~/.ssh` or `~/.aws`, wandering into `/etc`, or an over-eager
`docker system prune` taking out unrelated services. It is **not** built to stop a
deliberately malicious agent, and it does not defend against kernel-level container
escape. That scope is what makes mounting a Docker socket and mirroring the host
userland acceptable — the escalation paths they open require *intent*, not an accident.

If you need to contain a hostile process, use a VM, not this.

## What it does

- **Mirrors the host userland** (`/usr`) read-only, so the box has your exact tools and
  compiler versions with zero per-project toolchain setup. The image itself is nearly
  empty — just usr-merge symlinks, mountpoints, and a rescue busybox.
- **Same-path mounts** (`/path` → `/path`) so absolute paths in `compile_commands.json`,
  `ccache`, and diagnostics stay valid inside and out. The one exception is opt-in:
  `[remap]` shows a tree at another path when its real one says too much.
- **Explicit read-write holes** via repeatable `--ro`/`--rw`. Nesting works in any order:
  `--ro ~/code --rw ~/code/project` makes `~/code` read-only with a writable window.
- **Ephemeral by construction**: read-only rootfs, a tmpfs `/tmp`, and a tmpfs `$HOME`.
  Nothing persists except your explicit `--rw` mounts, and `~/.claude`.
- **Mirrors directory permissions, not just contents.** A tmpfs `$HOME` starts empty, so the
  parent directories of anything mounted under it have to be created — and a container
  runtime creates them `0755` whatever your host says. `limes` gives each one the mode its
  host counterpart has, so `~/.gnupg` arrives `0700` (gpg refuses to stop warning otherwise)
  and so does `~/.local`.
- **Keeps git's index from thrashing.** Inside the sandbox you are container uid 0 (that
  *is* you — see below), so every host file stats as uid 0, while the index on disk records
  uid 1000. Git's default `core.checkStat` compares owners, so every entry looks modified:
  `git status` re-hashes the whole work tree and rewrites the index, and then the host does
  the same in reverse, forever. limes gives the sandbox its own **system** gitconfig
  (`core.checkStat = minimal`, via `GIT_CONFIG_SYSTEM`) which drops the fields a bind mount
  can't preserve. Lowest tier, so your `~/.gitconfig` and any repo still override it; your
  own config is never touched, on either side. `--no-system-gitconfig` opts out.
- **One sandbox per workspace.** A second `lim` in the same directory *joins* the first
  rather than building another beside it — two terminals on your host are two shells on one
  machine, and inside they likewise share `$HOME`, `/tmp` and the process table. The
  sandbox stops when its last shell leaves. Sibling directories with the same basename
  (`~/a/test` and `~/b/test`) are different workspaces and get different sandboxes. If you
  ask for a *different* policy than the one already running — an extra `--rw`, say — limes
  refuses and prints the difference, rather than handing you a shell whose mounts quietly
  aren't the ones you typed.
- **Auto-detects agents**: if `claude` / `opencode` / `cursor-agent` / `pi` are on your
  host `PATH`, their program files are mounted read-only and their auth/state read-write, so
  they run already signed in. Opt out with `--no-agents`, or per agent with `--no-claude` /
  `--no-opencode` / `--no-cursor` / `--no-pi`. Their state is the host's own, sessions
  included, so a session started inside resumes outside and the other way round.
- **Forwards credentials, never keys**: the SSH agent socket, the GPG *extra* (restricted)
  socket, and `~/.gitconfig` — the container can *use* your keys while the agent is
  unlocked but cannot read them out.
- **…and ssh's public config with it**: `~/.ssh/config`, everything it `Include`s,
  `known_hosts` and your `*.pub` files are mounted read-only, so `ssh <alias>` inside means
  what it means outside. Private keys never come in — a file that opens
  `-----BEGIN … PRIVATE KEY-----` is skipped whatever it is called, and `~/.ssh` itself is
  never mounted as a directory. A symlinked config (a dotfiles repo) lands at its own path,
  which is what makes this worth a built-in rather than a `[mounts]` entry you write.
- **Brokers secrets through [sub rosa](https://github.com/KrzaQ/sub-rosa)**: if `rosa` is
  on your `PATH` and its agent is running, the socket and client are mounted in, so a
  sandboxed process can *request* a secret and you approve it on rosa's own tty — a channel
  the sandbox cannot reach. `~/.config/rosa` — the encrypted store, beside the socket — is
  shadowed inside, so no config mounting `~/.config` can leak it; the socket still lands on
  top. Point rosa's `store` outside that directory and hiding it is back on you.
- **Dedicated rootless daemon** with its own data-root, so `lim prune` can only ever
  remove limes's own containers/images/volumes — never anything on your system daemon.
- **Sets `LIMES_VERSION`** inside the sandbox — presence tells a shell/script it's running
  in limes (`[[ -n $LIMES_VERSION ]]`), and the value is the limes version.

## Usage

```
lim                       # zsh in a sandbox of $PWD (read-write)
lim run -- make test      # run a command instead of a shell
lim --ro ~/code --rw ~/code/project    # read-only tree with a writable window
lim --ro ~/.config --hide ~/.config/gh # ...and a subtractive hole: empty inside
lim --dry-run             # print the docker commands it would execute, and stop
lim --no-agents           # don't mount claude/opencode/cursor/pi
lim --no-gpg --no-docker  # turn off individual forwards for one run

lim trust add             # approve this project's .limes.local.toml (see below)
lim bootstrap             # one-time: set up the rootless daemon + build the image
lim doctor                # health check of the installation
lim build                 # (re)build the image
lim status                # list running sandboxes, and how many shells are in each
lim exec <name>           # a shell into a sandbox by name (a bare `lim` joins by workspace)
lim stop --all            # stop running sandboxes
lim prune                 # reclaim space (safe: dedicated daemon)
lim docker ps             # run docker against the limes daemon
```

A terminal is allocated only when there is one, so `lim run -- <cmd>` works unattended from
a script, cron or CI. Piping behaves as it does on the host — `lim run -- make test | tee
log` gets the same plain output `make test | tee log` would, rather than a log full of
raw-mode `^M` and colour the tool emitted only because it thought it had a terminal.

## Setup

`lim bootstrap` names any missing prerequisites and stops (it never runs a package manager
for you). They're all in **official repos** — `docker`, `rootlesskit`, `slirp4netns`, and
`shadow` (for `newuidmap`) — so there's no AUR package on Arch and no
`docker-ce-rootless-extras` on Debian/Ubuntu: limes vendors the rootless launcher
(`dockerd-rootless.sh`, from Moby, Apache-2.0) and installs it to `~/.local/share/limes/bin`
itself. Once the prerequisites and subuid/subgid ranges are in place, bootstrap writes a
`limes-docker.service` user unit, starts it, and builds the image. Run `lim doctor` any time
to see what's missing.

Auto mode inside the container relies on your host `~/.claude` settings — remove any
`permissions.disableAutoMode` and set `"defaultMode": "acceptEdits"` in
`~/.claude/settings.json` if you want `claude --permission-mode auto` available.

## Configuration

Standing default mounts live in `~/.config/limes/config.toml` (honoring
`$XDG_CONFIG_HOME`). It's **per-machine and hand-written** — not something you sync,
since it names absolute paths that differ across machines (same idea as `~/.gitconfig`).

```toml
[mounts]
"/storage"    = "ro"                          # shorthand for { mode = "ro" }
"~/scratch"   = { mode = "rw" }
"~/.zshrc"    = { mode = "ro", link = "parent" }   # recreate the symlink, mount its dir
"~/.zshrc.local" = { mode = "ro", optional = true } # skip if absent
"~/.config/gh" = "hide"                       # exists inside, but empty
```

The sandbox takes **the host's own hostname**, so a prompt built on `%m` reads identically
inside and out — without it you get the container ID, which changes every run and reads as
noise. If you'd rather tell them apart, `hostname_suffix = "limes"` (or `--hostname-suffix`
for one run) gives `krzaq-limes`. A suffix containing a dot is rejected, because zsh's `%m`
truncates at the first dot and the setting would silently appear to do nothing; on an FQDN
host the suffix is appended whole, so `box.lan` becomes `box.lan-limes`.

A `[forward]` table carries standing on/off switches for the credential and socket
forwards, for the same reason: a machine where you never want GPG forwarded shouldn't need
a flag on every run.

```toml
[forward]
ssh    = true    # SSH agent socket           (default: on)
gpg    = false   # GPG extra agent socket     (default: on)
rosa   = true    # sub rosa broker + client   (default: on)
docker = false   # the limes docker socket    (default: on)

gpg_unrestricted = true   # S.gpg-agent instead of S.gpg-agent.extra  (default: off)
```

All four are on by default and each no-ops silently when the thing it forwards isn't there,
so the defaults stay harmless on a host running none of them. Every one has a matching pair
of flags — `--gpg` / `--no-gpg`, `--docker` / `--no-docker`, and so on — and the CLI wins
over config in *both* directions, so a standing `gpg = false` is still escapable with
`--gpg` for a single run. `docker = false` drops the socket *and* `DOCKER_HOST`, so nothing
inside is left pointing at a socket that isn't there.

The docker socket is forwarded behind a small proxy — the sandbox's own `lim`, run inside it
— that stamps `limes.owner=<sandbox>` onto every container created through it, whatever the
client (CLI, compose, an SDK, testcontainers). When the sandbox's last shell leaves, those
containers are torn down with it, so a fixture a test spun up can't outlive the sandbox that
started it. `lim ps` shows each sandbox's live child count, and flags any container on the
daemon with no live parent so a leak from a crashed sandbox stays visible rather than
silently accumulating.

`gpg_unrestricted` (`--gpg-unrestricted`) is the one switch here that defaults *off*. The
extra socket asks pinentry to confirm every use of a key, and that confirmation is what
makes handing a sandbox your signing key reasonable. But gpg-agent will not trust a
client-supplied tty for it, so with a tty-only `pinentry-program` there is nowhere to draw
the prompt and every signature fails with `Operation cancelled` — cached passphrase or not,
and identically from the host over that same socket. Where a graphical pinentry isn't an
option, this switch is the difference between signing from a sandbox and not. It costs
exactly this: while the passphrase is cached, anything inside can sign as you unprompted.
The key itself still never enters the sandbox.

The generated **system gitconfig** (see *What it does*) has the same shape of switch:

```toml
system_gitconfig = false   # default: on
```

or `--no-system-gitconfig` for one run. Leaving it on costs nothing — it is one generated
file mounted read-only, and it sits at git's lowest precedence tier, so anything you set in
`~/.gitconfig` or in a repo wins. Turn it off if you'd rather manage `core.checkStat`
yourself, keeping in mind the sandbox will otherwise rewrite the index of every repo you
touch. Note it governs *only* that generated file: `~/.gitconfig` is mounted read-only
either way.

The path is the key (so a path can't be listed twice), `~` and `$VAR` are expanded, and
`"ro"` is shorthand for `{ mode = "ro" }`. Every path must exist — a missing one is a hard
error, just like a bad `--ro`/`--rw` — unless `optional = true`, which skips it. Config
mounts override the built-in defaults but lose to CLI flags, so `--rw <path>` still wins for
a single run, and `--no-config` ignores config entirely. See `config.toml.example`.

The workspace is a built-in default, so it is covered by that rule too — and the one time
that surprises people is when a config entry names the very directory you are working in. A
drop-in mounting some repo `ro` (so its symlinks resolve inside every *other* sandbox) wins
on the exact path the day that repo becomes the workspace, and the only symptom is `EROFS`
from your editor. limes warns when the workspace ends up read-only or hidden and nobody
asked for it on the command line; `--rw <workspace>` is the override. It stays a warning
rather than a refusal, since a read-only workspace is a reasonable thing to want on purpose.

**`link = "parent"`** is what any symlinked path needs. docker flattens a symlink when it
mounts it, so a plain entry collapses source *and* destination onto the target and leaves
nothing at the symlink's own path — a tool on `PATH` via a symlink (pipx's `~/.local/bin/*`,
say) is simply absent inside, which reads as "the mount didn't work" rather than as a
symlink problem. It also breaks config like `~/.zshrc` that finds its plugins relative to
its *own* resolved path. With `link = "parent"`, limes instead **recreates the symlink**
inside (pointing at the same target) and mounts the target's **parent directory** — so
siblings like a zsh `plugins/` dir come along, and self-locating config resolves exactly as
on the host.

**`hide`** is the subtractive mode: the path exists inside the sandbox but is empty, and
the host's contents are unreachable. It's for punching a hole in a mount that is otherwise
too broad — mounting `~/.config` ro to make 35 tools work, minus the handful of directories
under it that hold credentials. Precedence is the ordinary one, so a `hide` beats any
earlier mount of the same path, and depth-sorting puts it on top of its parent. It applies
to **directories only** (hiding a file is a hard error naming its parent), the shadow is
writable but ephemeral — an app that recreates its config finds an empty dir and gets on
with it, and nothing it writes reaches the host — it takes the host directory's own
permissions, so hiding a `0700` credential dir never leaves a `0755` one in its place, and
hiding a path that doesn't exist is a silent no-op rather than an error, so a synced drop-in
can name dirs that exist on only some of your machines.

Be clear-eyed about what it is: **a blocklist, and blocklists rot.** The tool you install
next month puts a token in `~/.config/newtool/`, nobody updates the list, and nothing warns
you. `hide` is a bridge, not a guarantee of completeness — the real fix is not mounting
`~/.config` wholesale in the first place. It does not change the standing rule that
credentials should reach the sandbox as *oracles* (agent sockets), never as key material.

**Environment:** the sandbox's environment starts nearly empty. limes sets `HOME`,
`LIMES_VERSION`, `XDG_RUNTIME_DIR` and whatever the forwards need; nothing is inherited from
the shell you ran `lim` in. An `[env]` table is how anything else gets there:

```toml
[env]
RUST_LOG    = "debug"
ARCESSE_URL = "http://192.0.2.10/"
```

**Plain key/value, and that is the whole feature.** The value is taken verbatim — no `~`, no
`$VAR` — and there is deliberately no form that reads the host's own environment. Every
credential limes forwards is an *oracle* (an agent socket, a broker), never key material, and
a `{ host = true }` spelling would be the first mechanism to hand a sandbox a secret it can
read and copy. `-e NAME` still passes the host's value through for a single run, which is the
right place for that decision: typed, once, in the open. (`-e NAME` whose variable is unset is
an error naming it, rather than the silent drop Docker would do.)

`HOME` and `LIMES_VERSION` are refused. limes computes against both — the mount table's
fabricated-directory scan and the generated `/etc/passwd` are keyed off `$HOME`, and
`LIMES_VERSION` is the marker scripts detect the sandbox with — so a different value is a
broken sandbox, not a configured one.

Precedence is the usual chain, with the forwards below you and the CLI above:

```text
built-ins → forwards → config.toml/config.d → .limes.local.toml → -e
```

Unlike mounts, the environment is **part of the joining policy**. `docker run` bakes it into
the container, so a second `lim` in the same workspace cannot apply a different `[env]` or
`-e` — it would silently get the first one's. Instead it refuses and prints the difference,
the same way a mismatched mount does. Only the working directory stays exempt (`docker exec`
carries its own), which is what lets `cd src && lim` land where you are.

**Remap:** some trees live at a path that says more than it should, such as a customer's
name. Every `pwd`, log line and compiler message inside the sandbox repeats it. `[remap]`
shows the tree at a different path:

```toml
[remap]
"~/code/client/proj" = "/work"
```

`lim` in `proj` lands in `/work`, and `lim` in `proj/src` lands in `/work/src`. Every mount
at or below the remapped directory moves with it, so a `hide` or a `--ro` inside the tree
still nests. When several entries contain the workspace, the deepest host path wins. When
two name the same directory, the later layer wins.

Know what it costs and what it does not do:

- It breaks the same-path rule for that tree, on purpose. Absolute paths written inside
  (`compile_commands.json`, ccache, diagnostics) name `/work`, which means nothing on the
  host.
- Claude Code keys its per-project state in `~/.claude/projects/` by path, so a session
  inside the sandbox is a different project from one on the host.
- **It is cosmetic, not a secret.** The kernel still reports the host path: the root field
  of `/proc/self/mountinfo` names the source of every bind. It stops the path from turning
  up by accident, which is the threat model, not a process that goes looking.
- A mount *above* the tree (`"~/code" = "ro"`) cannot move, because it carries other trees
  too. The real path stays visible through it, and `lim` warns about it. A `hide` on a
  directory between the two closes the hole.
- The destination must be absolute. It may not cover another mount of the sandbox
  (`/usr`, `$HOME`) or land inside a bind. Inside a tmpfs (`/tmp`, `$HOME`) is fine.
- Linux only. The macOS backend refuses a remap that applies, because Seatbelt filters
  paths and cannot move them.

The remap is part of the joining policy, like the mounts it changes. A host path that does
not exist is skipped, so a synced drop-in can name trees that exist on only some machines.

**Data-root:** the daemon keeps its images and layers in `~/.local/share/limes/docker`.
It stacks an overlay over that path, so it has to sit on a filesystem the kernel accepts as
an overlayfs `upperdir` — and an encrypted home (ecryptfs, as offered by several distro
installers) is not one. On such a machine, point it elsewhere:

```toml
data_root = "/var/lib/limes/you/docker"   # absolute; any path you own on ext4/xfs/btrfs
```

`lim bootstrap` refuses to set up a daemon whose data-root cannot work, and `lim doctor`
reports the filesystem — without either, the symptom is an `EINVAL` deep inside a buildkit
cache mount on your first image build, which names neither the data-root nor the reason.

**Toolchains:** rbenv, rustup, uv and the like keep their state under `$HOME`, which the
sandbox shadows with a tmpfs — so inside, `ruby` is the system copy, not your rbenv-selected
version, and `cargo` and `uv` are simply absent. The `[toolchains]` section mirrors a named
toolchain's tree in at the host's paths, so the host's selection carries through (limes
mirrors paths identically, which is what lets rbenv's shims, cargo's absolute paths and uv's
managed pythons resolve exactly as they do outside):

```toml
[toolchains]
uv    = "ro"                          # pythons + tools visible; not mutable from inside
rust  = "ro"                          # host rustup toolchains + cargo, registry cache shared
rbenv = { mode = "rw", optional = true }   # installs inside reach the host; skip if absent
npm   = { mode = "ro", optional = true }   # ~/.npm cache (incl. npx) shared, so `npx` reuses it
nvm   = { mode = "ro", optional = true }   # host's nvm node installs, if node comes from nvm
dlang = { mode = "ro", optional = true }   # dmd/ldc config + dub's package and build cache
```

Modes: `ro` (run the installed versions, can't add/remove them), `rw` (also `gem install` /
`uv tool install` into the host tree). Caches are always read-write regardless — a read-only
cache is a footgun (`uv` can't install even into a writable in-tree venv), not protection.
`overlay` — ro base with an ephemeral writable upper, so installs inside touch nothing on the
host — is the intended endgame but not yet built; it parses and is refused for now. A
toolchain named but not installed is a hard error unless marked `optional = true`, so "why is
ruby the system one inside?" fails loudly at the config rather than silently. Recipes ship for
`rbenv`, `rust`, `uv`, `npm`, `nvm` and `dlang`; naming any other is an error until its recipe
is added.

`rust` brings in `~/.rustup` and `~/.cargo/bin` (so `rustup show` inside reports the same
toolchain as outside), the cargo config and the `cargo install` ledger, and — always
read-write, per the rule above — the `~/.cargo/registry` and `~/.cargo/git` caches, without
which no build inside can so much as extract a crate. It mounts those paths individually
rather than the cargo home as a whole, because `~/.cargo/credentials.toml` is your crates.io
API token and credentials reach a sandbox as oracles or not at all.

`dlang` is the one recipe whose missing piece is *not* under `$HOME`. The compilers arrive
through the `/usr` mirror and are then inert: `dmd` reads exactly one config path and dies
without it (``Error: `object` not found … config file: /etc/dmd.conf``), and `ldc2` fails the
same way. So it also mounts `/etc/dmd.conf`, `/etc/ldc2.conf` and friends — **always
read-only, whatever the mode**, since `rw` is about your own toolchain tree and should not
extend to rewriting how the host itself compiles. The `$HOME` half is `~/.dub`, always
read-write like any cache: it holds both the fetched package store and the build cache, and
dub cannot resolve or build against a read-only one. Presence keys off `/etc/dmd.conf`, so a
host whose D came from dlang.org's `install.sh` (everything under `~/dlang`, nothing in
`/etc`) is skipped rather than detected — name the paths in `[mounts]` there.

**Host network:** the sandbox is a container on limes' rootless daemon, and by default it
joins the host network — which in rootless mode is rootlesskit's namespace, *not* the real
host's, so it does not expose the machine's own services. That is where docker-published
ports land, so tools inside can reach a `-p 5432` database that the default bridge cannot.
`--no-host-network` (or `host_network = false`) puts a single run back on the bridge, where
sibling containers are reachable by IP but published ports are not.

**GPU:** the sandbox passes the GPU through by default — the DRM render nodes
(`/dev/dri/renderD*`) plus `/dev/nvidia*` when present. This is on because it is a no-op on
a machine with no GPU (nothing to pass), and because without it a GL/EGL workload on an
nvidia host *crashes*: the host's nvidia userland is in the mounted `/usr`, but with no
device present `libnvidia-egl-gbm` faults instead of falling back, taking Xvfb and anything
GL-adjacent down with it. With the render node passed, EGL initializes on the real GPU and
it works. It composes with the security posture (cap-drop ALL, read-only, no-new-privileges)
— a device grants access to itself, not a capability. The privileged `card*`/modeset nodes
are deliberately left out; render nodes are the unprivileged compute interface and enough.
`--no-gpu` (or `gpu = false`) passes nothing, for a run that wants no device access or to
keep a hybrid laptop's dGPU asleep. Access still needs the host user to be able to open the
node (the `render`/`video` group, or an ACL) — limes passes the device, it can't grant you
permission to it.

**Drop-ins:** alongside `config.toml`, limes also reads `~/.config/limes/config.d/*.toml`
(merged, `config.toml` winning on collisions). `config.toml` is yours to hand-write;
`config.d/` is for whole files owned by tools or installers — e.g. a dotfiles repo can ship
one declaring its shell rc files with `link = "parent"`, so your full shell environment
mirrors into the sandbox without limes needing to know anything about it.

## Per-project settings

Some mounts belong to one project and nowhere else. Put them in a **`.limes.local.toml`**
next to the project:

```toml
[mounts]
"~/code/shared/support" = "rw"
"../sibling-checkout"   = "ro"       # relative to THIS FILE, not your cwd
```

Same four tables as `config.toml` — `[mounts]`, `[toolchains]`, `[env]` and `[remap]`, with
the same modes and the same `link`/`optional` behaviour. In a project file `"." = "/work"`
is the usual remap: it moves the directory the file sits in. Machine-wide settings (`[forward]`,
`data_root`, `host_network`, `gpu`, `hostname_suffix`) are refused here, naming the file: a
project does not get to decide how your machine runs every sandbox.

`[env]` is accepted because a project's service URL or log level belongs to it as squarely
as its mounts do, and because the table is only ever literals — nothing here reads the
host's own environment, so the line this schema draws stays where it is. What it *can* do is
steer which program runs: `PATH`, `LD_PRELOAD`, `BASH_ENV`, `PYTHONSTARTUP`, `NODE_OPTIONS`
and `GIT_SSH_COMMAND` all decide that, and a `PATH` leading with a repo directory means
anything committed there shadows the real tool inside the sandbox. That is a legitimate
thing to want, so it isn't refused — but it is why `lim trust add` prints every name **with
its value**, and why an edit that appends one directory to a `PATH` shows up as the two
lines it actually is.

Every `.limes.local.toml` from the current directory **up to `$HOME`** applies,
shallowest-first, so a file at `~/code/work/` covers every repo beneath it — including ones
you clone next month — and a per-repo file refines it. That is also what makes `cd src &&
lim` keep the project's mounts instead of silently dropping them.

The file is untracked by design: it names absolute host paths that mean nothing on anyone
else's machine. `.limes.toml` (no `.local`) is deliberately unclaimed.

### Approving it

The workspace is mounted **read-write**, so a project file limes obeyed unconditionally
would let anything inside the sandbox grant itself a mount by appending to it. So limes
obeys one only after you approve it, and any edit revokes that until you approve it again —
the same bargain direnv makes with `.envrc`:

```
lim trust init      # write a starter .limes.local.toml here
lim trust add       # approve the project files in effect here
lim trust           # what's approved, and what's pending
lim trust revoke    # withdraw approval
```

An unapproved or edited file refuses the run and prints what it would grant, or what
changed:

```
$ lim
Error: refusing to run: an unapproved project file is in effect

  /home/you/code/proj/.limes.local.toml — changed since it was approved
      - /srv/data  ro
      + /srv/data  rw

review the above, then run `lim trust add` to approve it
```

Approvals are byte-exact copies kept in `$XDG_DATA_HOME/limes/trust/` — **data, not
config**, so a dotfiles repo never syncs them: an approval is of one file's exact contents
on one machine, and propagating it would authorise a different file at the same path
somewhere else. Nothing mounts `~/.local` wholesale, so the store is not visible inside a
sandbox at all; if some config ever made it writable from inside, limes refuses to run
rather than pretend the gate still holds, and `lim doctor` reports the same.

`lim trust add` also offers to teach git to ignore the file — `core.excludesFile` (every
repo on this machine), `.gitignore`, or `.git/info/exclude` — and skips the offer entirely
once something already ignores it. `--ignore global|gitignore|exclude|none` chooses without
being asked, for scripts and over ssh; without a terminal it prints a hint and carries on,
so `lim trust add` never needs one.

A useful side effect of the gate: it is a **tripwire**. An approval failure you did not
cause means something inside a sandbox reached for its own policy.

`--no-local` ignores project files for one run, the way `--no-config` ignores the machine's.

## Building

```
cargo build --release      # produces target/release/lim
cargo install --path .     # installs `lim` into ~/.cargo/bin
```
