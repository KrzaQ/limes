//! ssh's *public* configuration, mounted so the forwarded agent has something to aim at.
//!
//! `forward.rs` hands the sandbox the agent socket — a signing oracle, never the keys. On
//! its own that is only half a working ssh: with a tmpfs `$HOME` and no `~/.ssh/config`,
//! the sandbox has no host aliases, no `User`, no `Port`, no `ProxyJump`, so `ssh <alias>`
//! resolves the alias as a DNS name and fails. This module supplies the other half on
//! exactly the rule `forward::gnupg_binds` follows: the public side comes in, the key
//! material never does.
//!
//! Three things make it more than one more line in `default_mounts`.
//!
//! **Symlinks.** A tracked `~/.ssh/config` is usually a link into a dotfiles repo. Every
//! path a *user* names goes through `mounts::canonicalize`, so `"~/.ssh/config" = "ro"` in
//! config mounts the repo file at *its own* path and leaves `~/.ssh/config` empty inside —
//! the same flattening `link = "parent"` exists for. Built-in mounts skip that step, and a
//! bind whose destination is spelled out lands the link *target's* content at the link's own
//! path, which is what ssh needs and needs no prelude. `docker inspect` reports the source
//! verbatim, so `policy`'s join comparison is unaffected.
//!
//! **`Include`.** A config that is one `Include hosts/*` line is a config that mounts
//! cleanly and still knows nothing. Unlike rosa's socket or gpg's homedir, ssh cannot be
//! asked to print what it would read, so limes has to own the rule here — `ssh_config(5)`'s:
//! `~` and `%d` expand, a relative path is relative to `~/.ssh`, globs match, and included
//! files may include further files.
//!
//! **What a glob can reach.** `Include *` in `~/.ssh` matches `id_ed25519` as readily as
//! `config`, so following includes without a floor would turn a careless config into the
//! one thing this tool must never do. The floor is not a name pattern — `IdentityFile` can
//! name anything — it is the file's own first line: PEM and OpenSSH private keys both open
//! `-----BEGIN … PRIVATE KEY-----`, which is an exact statement about content rather than a
//! guess about naming. Directories are skipped for a related reason: ssh cannot read one as
//! config, so nothing here has cause to mount `~/.ssh` itself.

use std::path::{Path, PathBuf};

use crate::mounts::Mount;

/// openssh's own ceiling on nested `Include` depth. Matching it means a config it accepts
/// arrives complete, and one it rejects is not something limes needs an opinion about.
const MAX_DEPTH: usize = 16;

/// The public ssh files worth mounting, all read-only and all same-path.
///
/// Takes `$HOME` rather than a `Context` so the whole rule stays testable against a
/// fabricated home, the way `identity` and `seatbelt` are testable off-platform.
pub fn mounts(home: &Path) -> Vec<Mount> {
    let dir = home.join(".ssh");
    let config = dir.join("config");

    let mut out = Vec::new();
    push_file(&mut out, &config);
    // `known_hosts` is the oldest entry here — it predates the rest by everything — and it
    // moved out of `default_mounts` to sit with the config it belongs to, not to change.
    push_file(&mut out, &dir.join("known_hosts"));
    // Public halves. Not merely harmless: `IdentitiesOnly yes` restricts ssh to the keys the
    // config names, and it matches an *agent* key by the public half — so without these a
    // forwarded agent full of usable keys is offered none of them.
    for p in public_keys(&dir) {
        push_file(&mut out, &p);
    }

    let mut seen = Vec::new();
    collect_includes(&config, &dir, home, 0, &mut seen, &mut out);
    out
}

/// Every `*.pub` in the ssh directory, name-sorted.
///
/// Sorted because this list becomes part of the mount table `policy` diffs against a running
/// sandbox, and `read_dir` order is whatever the filesystem feels like — an unsorted list
/// would make joins refuse at random.
fn public_keys(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "pub"))
        .collect();
    out.sort();
    out
}

/// Walk `file`'s `Include` directives, mounting what they name and recursing into it.
///
/// `seen` is keyed on the literal path rather than the canonical one on purpose: it exists
/// to stop a cycle, and the literal path is also what was mounted, so the two agree.
fn collect_includes(
    file: &Path,
    dir: &Path,
    home: &Path,
    depth: usize,
    seen: &mut Vec<PathBuf>,
    out: &mut Vec<Mount>,
) {
    if depth >= MAX_DEPTH || seen.iter().any(|p| p == file) {
        return;
    }
    seen.push(file.to_path_buf());
    let Ok(text) = std::fs::read_to_string(file) else {
        return; // Unreadable or not UTF-8: ssh will complain about it far more usefully.
    };
    for line in text.lines() {
        for arg in include_args(line).into_iter().flatten() {
            for p in resolve(&arg, dir, home) {
                if push_file(out, &p) {
                    collect_includes(&p, dir, home, depth + 1, seen, out);
                }
            }
        }
    }
}

/// Mount `p` read-only if it is a file limes is willing to carry. Reports whether it is,
/// which is also the answer to "is this worth reading for further includes".
///
/// Directories fall out here rather than at a guard higher up: ssh cannot read one as
/// config, so the only path a directory could take into the sandbox is a mistake, and
/// `~/.ssh` itself is a directory like any other.
fn push_file(out: &mut Vec<Mount>, p: &Path) -> bool {
    // `is_file` follows symlinks, so a dangling link is skipped along with the directories.
    if !p.is_file() || is_private_key(p) {
        return false;
    }
    if !out.iter().any(|m| m.path == p) {
        out.push(Mount::ro(p.to_path_buf()));
    }
    true
}

/// Whether the file opens as a private key, in the only terms that are not a guess.
///
/// Both encodings ssh uses — PEM and OpenSSH's own — begin `-----BEGIN … PRIVATE KEY-----`
/// at byte zero, so a short read settles it. A name-based rule could not: `IdentityFile`
/// takes an arbitrary path, and the mode says nothing either, since a `config` is commonly
/// 0600 too.
fn is_private_key(p: &Path) -> bool {
    use std::io::Read;

    let Ok(mut f) = std::fs::File::open(p) else {
        return true; // Unreadable: err toward not mounting it.
    };
    let mut head = [0u8; 128];
    let Ok(n) = f.read(&mut head) else {
        return true;
    };
    head[..n].windows(11).any(|w| w == b"PRIVATE KEY")
}

/// One `Include` line's arguments, or `None` for every other line.
///
/// `ssh_config(5)`: the keyword is case-insensitive and separated from its arguments by
/// whitespace or a single `=`; arguments are whitespace-separated and may be double-quoted.
fn include_args(line: &str) -> Option<Vec<String>> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let split = line.find(|c: char| c.is_whitespace() || c == '=')?;
    if !line[..split].eq_ignore_ascii_case("include") {
        return None;
    }
    let rest = line[split..].trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest);
    Some(tokenize(rest))
}

/// Split on whitespace, honoring double quotes and stopping at a comment.
fn tokenize(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut started = false;
    for c in s.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            // A `#` that begins a token comments out the rest of the line; one *inside* a
            // token is an ordinary character, because a path may legitimately contain it.
            '#' if !quoted && !started => break,
            c if c.is_whitespace() && !quoted => {
                if started {
                    out.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            c => {
                cur.push(c);
                started = true;
            }
        }
    }
    if started {
        out.push(cur);
    }
    out
}

/// Expand one `Include` argument to the paths it names on the host, name-sorted.
///
/// `~` and `%d` are the home directory; a relative path is relative to `~/.ssh` (this is a
/// *user* config — the system one resolves against `/etc/ssh`, and limes has no business
/// mounting that). Every other `%` token — `%h`, `%r`, `%p` — is a property of the
/// connection being made, which nothing here can know: those arguments are skipped rather
/// than guessed at, since a wrong path mounts something the user never named.
fn resolve(arg: &str, dir: &Path, home: &Path) -> Vec<PathBuf> {
    let Some(arg) = expand_tokens(arg, home) else {
        return Vec::new();
    };
    let arg = match arg.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None => PathBuf::from(&arg),
    };
    glob(&if arg.is_absolute() { arg } else { dir.join(arg) })
}

/// `%d` → home, `%%` → `%`. `None` if any other token appears.
fn expand_tokens(arg: &str, home: &Path) -> Option<String> {
    let mut out = String::new();
    let mut chars = arg.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            '%' => out.push('%'),
            'd' => out.push_str(&home.to_string_lossy()),
            _ => return None,
        }
    }
    Some(out)
}

/// Expand a shell-style pattern against the filesystem, component by component.
///
/// Hand-rolled rather than pulled in: `*` and `?` are the whole of what an `Include` uses in
/// practice, and a dependency for two dozen lines is a poor trade in a tool whose whole
/// premise is not carrying things it can supply itself. A component with no metacharacter is
/// joined verbatim, so a pattern that is a plain path costs no directory reads at all.
///
/// Matches are name-sorted at every level, for the reason `public_keys` gives.
fn glob(pattern: &Path) -> Vec<PathBuf> {
    let mut cur: Vec<PathBuf> = vec![PathBuf::from("/")];
    for comp in pattern.components().skip(1) {
        let name = comp.as_os_str().to_string_lossy().into_owned();
        if !name.contains(['*', '?']) {
            for p in &mut cur {
                p.push(&name);
            }
            continue;
        }
        let mut next = Vec::new();
        for parent in &cur {
            let Ok(rd) = std::fs::read_dir(parent) else {
                continue;
            };
            let mut names: Vec<String> =
                rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
            names.sort();
            for n in names {
                // glob(3): a leading dot is matched only by an explicit one, which is why
                // `Include *` does not sweep up a `.config-backup` — and, more to the point,
                // why the rule here is the same rule ssh applied when it read the line.
                if n.starts_with('.') && !name.starts_with('.') {
                    continue;
                }
                if matches(&name, &n) {
                    next.push(parent.join(n));
                }
            }
        }
        cur = next;
    }
    cur.retain(|p| p.exists());
    cur
}

/// `*` (any run, including empty) and `?` (exactly one) against one path component.
fn matches(pattern: &str, name: &str) -> bool {
    fn go(p: &[char], n: &[char]) -> bool {
        match p.first() {
            None => n.is_empty(),
            Some('*') => go(&p[1..], n) || (!n.is_empty() && go(p, &n[1..])),
            Some('?') => !n.is_empty() && go(&p[1..], &n[1..]),
            Some(c) => n.first() == Some(c) && go(&p[1..], &n[1..]),
        }
    }
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    go(&p, &n)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fabricated `$HOME` with a `.ssh` in it, removed when the test drops it.
    struct Home(PathBuf);

    impl Home {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!("limes-ssh-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(p.join(".ssh")).expect("fabricated home");
            Self(p)
        }
        fn ssh(&self) -> PathBuf {
            self.0.join(".ssh")
        }
        fn write(&self, rel: &str, body: &str) -> PathBuf {
            let p = self.ssh().join(rel);
            std::fs::create_dir_all(p.parent().expect("has a parent")).expect("mkdir");
            std::fs::write(&p, body).expect("write");
            p
        }
        fn paths(&self) -> Vec<PathBuf> {
            mounts(&self.0).into_iter().map(|m| m.path).collect()
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The base case, and the one that was missing entirely: a config with no includes.
    #[test]
    fn the_config_and_known_hosts_come_in() {
        let h = Home::new("base");
        h.write("config", "ForwardAgent no\n");
        h.write("known_hosts", "example.com ssh-ed25519 AAAA\n");
        assert_eq!(h.paths(), vec![h.ssh().join("config"), h.ssh().join("known_hosts")]);
    }

    /// The motivating case. A tracked config is a link into a dotfiles repo, and the mount
    /// has to be spelled at the *link's* path — canonicalizing it (what config's `[mounts]`
    /// does) lands the repo file at its own path and leaves `~/.ssh/config` empty inside.
    #[test]
    fn a_symlinked_config_is_mounted_at_its_own_path() {
        let h = Home::new("symlink");
        let repo = h.0.join("repo");
        std::fs::create_dir_all(&repo).expect("repo");
        std::fs::write(repo.join("config"), "Include hosts/*\n").expect("write");
        std::os::unix::fs::symlink(repo.join("config"), h.ssh().join("config")).expect("link");
        h.write("hosts/one.conf", "Host one\n  HostName 10.0.0.1\n");

        let paths = h.paths();
        assert!(paths.contains(&h.ssh().join("config")), "{paths:?}");
        assert!(
            !paths.contains(&repo.join("config")),
            "the repo path is never the mount: {paths:?}"
        );
        // ...and the include was followed *through* the link.
        assert!(paths.contains(&h.ssh().join("hosts/one.conf")), "{paths:?}");
    }

    /// A config that is one `Include` line mounts cleanly and knows nothing without this.
    ///
    /// The nested include also pins the rule that reads wrong at a glance: a relative path
    /// is relative to `~/.ssh`, *not* to the file it appears in — so `a.conf`, itself under
    /// `hosts/`, names `more/b.conf` and means `~/.ssh/more/b.conf`.
    #[test]
    fn includes_are_followed_recursively() {
        let h = Home::new("include");
        h.write("config", "Include hosts/*\n");
        h.write("hosts/a.conf", "Include more/b.conf\n");
        h.write("more/b.conf", "Host b\n");
        h.write("hosts/more/b.conf", "Host wrong\n");

        let paths = h.paths();
        assert!(paths.contains(&h.ssh().join("hosts/a.conf")), "{paths:?}");
        assert!(paths.contains(&h.ssh().join("more/b.conf")), "{paths:?}");
        assert!(!paths.contains(&h.ssh().join("hosts/more/b.conf")), "{paths:?}");
    }

    /// The whole reason following includes needs a floor: a glob in `~/.ssh` reaches the
    /// keys, and limes forwarding key material is the one outcome that is never acceptable.
    #[test]
    fn a_private_key_is_never_mounted() {
        let h = Home::new("keys");
        h.write("config", "Include *\n");
        h.write("id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n");
        h.write("id_rsa", "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n");
        h.write("id_ed25519.pub", "ssh-ed25519 AAAA me@host\n");

        let paths = h.paths();
        assert!(!paths.contains(&h.ssh().join("id_ed25519")), "{paths:?}");
        assert!(!paths.contains(&h.ssh().join("id_rsa")), "{paths:?}");
        // The public half is the gpg pubring of this module: it comes in, and has to, or
        // `IdentitiesOnly yes` offers the agent's keys to nobody.
        assert!(paths.contains(&h.ssh().join("id_ed25519.pub")), "{paths:?}");
    }

    /// `~/.ssh` is a directory, and so is anything else a glob might name. Nothing here may
    /// mount one — a directory mount would carry every key in it.
    #[test]
    fn a_directory_is_never_mounted() {
        let h = Home::new("dir");
        h.write("config", "Include hosts\nInclude *\n");
        h.write("hosts/a.conf", "Host a\n");
        let paths = h.paths();
        assert!(!paths.contains(&h.ssh().join("hosts")), "{paths:?}");
        assert!(!paths.contains(&h.0), "{paths:?}");
    }

    /// A config that includes itself is a config ssh rejects; limes must merely not hang.
    #[test]
    fn an_include_cycle_terminates() {
        let h = Home::new("cycle");
        h.write("config", "Include loop.conf\n");
        h.write("loop.conf", "Include config\n");
        assert_eq!(h.paths(), vec![h.ssh().join("config"), h.ssh().join("loop.conf")]);
    }

    /// An unresolvable token names a path only the connection knows, so guessing one would
    /// mount something the user never wrote.
    #[test]
    fn a_connection_token_is_skipped_and_the_home_token_is_not() {
        let h = Home::new("tokens");
        h.write("config", "Include %d/.ssh/by-home.conf\nInclude per-host-%h.conf\n");
        h.write("by-home.conf", "Host x\n");
        h.write("per-host-%h.conf", "Host y\n");

        let paths = h.paths();
        assert!(paths.contains(&h.ssh().join("by-home.conf")), "{paths:?}");
        assert!(paths.iter().all(|p| !p.ends_with("per-host-%h.conf")), "{paths:?}");
    }

    #[test]
    fn include_lines_are_recognised_the_way_ssh_reads_them() {
        assert_eq!(include_args("Include a b"), Some(vec!["a".into(), "b".into()]));
        assert_eq!(include_args("  include=a"), Some(vec!["a".into()]));
        assert_eq!(include_args("INCLUDE \"with space\""), Some(vec!["with space".into()]));
        assert_eq!(include_args("Include a # trailing"), Some(vec!["a".into()]));
        assert_eq!(include_args("# Include a"), None);
        assert_eq!(include_args("IncludeFoo a"), None);
        assert_eq!(include_args("Host include"), None);
    }

    #[test]
    fn glob_metacharacters() {
        assert!(matches("*", "anything"));
        assert!(matches("*.conf", "work.conf"));
        assert!(!matches("*.conf", "work.conf.bak"));
        assert!(matches("id_?.pub", "id_a.pub"));
        assert!(!matches("id_?.pub", "id_ab.pub"));
        assert!(matches("a*b*c", "abc"));
        assert!(!matches("a*b*c", "acb"));
    }
}
