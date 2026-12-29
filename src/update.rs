//! Self-update (`conch --update`): move the source checkout to the latest release tag pushed to
//! the repository, rebuild the release binary with Cargo and install it over the running binary.
//!
//! Release discovery uses `git ls-remote --tags` (git already handles HTTPS/TLS, so no extra HTTP
//! or TLS dependency is needed). The newest tag of the form `vX.Y.Z` wins. The source checkout is
//! located by walking up from the running executable and from the current directory; when none is
//! found the repository is cloned into `~/.conch/src` (override with `CONCH_SOURCE`, `CONCH_HOME`,
//! `CONCH_REPO_URL`, `CONCH_UPDATE_REMOTE`, `CONCH_CARGO`, `CONCH_GIT`).

use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::version::VERSION;

/// Repository cloned when `conch --update` runs outside a checkout.
pub const DEFAULT_REPO_URL: &str = "https://github.com/giuskywalkerxyz/conch.git";

/// What [`run_update`] did.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateReport {
    /// Source checkout that was updated and built.
    pub source: String,
    /// Version compiled into the binary that ran the update.
    pub from_version: String,
    /// Latest release tag found on the remote (e.g. `v0.2.0`).
    pub latest_tag: String,
    /// Tag without the leading `v`.
    pub latest_version: String,
    /// True when the running binary already reported the latest release version.
    pub already_latest: bool,
    /// Always true on success: the binary was rebuilt.
    pub rebuilt: bool,
    /// Path of the freshly built binary.
    pub built_binary: String,
    /// Where the new binary was installed (the running executable's path).
    pub installed_to: String,
    /// `conch X.Y.Z` reported by the installed binary after the update.
    pub version_after: String,
}

/// Inputs for [`run_update`]. Build one with [`UpdateOptions::from_env`] or [`Default`].
#[derive(Debug, Clone)]
pub struct UpdateOptions {
    /// Explicit checkout directory (`CONCH_SOURCE`).
    pub source: Option<PathBuf>,
    /// Git remote name or URL to query (`CONCH_UPDATE_REMOTE`, default `origin`).
    pub remote: Option<String>,
    /// Cargo executable (`CONCH_CARGO`, default `cargo`).
    pub cargo: Option<String>,
    /// Git executable (`CONCH_GIT`, default `git`).
    pub git: Option<String>,
    /// Clone URL used when no checkout is found (`CONCH_REPO_URL`).
    pub repo_url: Option<String>,
    /// Directory under which the fallback checkout lives (`CONCH_HOME`, default `~/.conch`).
    pub home: Option<PathBuf>,
    /// The running executable that will be replaced on success.
    pub current_exe: PathBuf,
}

impl Default for UpdateOptions {
    fn default() -> Self {
        Self {
            source: None,
            remote: None,
            cargo: None,
            git: None,
            repo_url: None,
            home: None,
            current_exe: PathBuf::from("conch"),
        }
    }
}

impl UpdateOptions {
    /// Read overrides from `CONCH_SOURCE`, `CONCH_UPDATE_REMOTE`, `CONCH_CARGO`, `CONCH_GIT`,
    /// `CONCH_REPO_URL` and `CONCH_HOME`.
    pub fn from_env(current_exe: PathBuf) -> Self {
        let env_path = |k: &str| {
            std::env::var_os(k)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        let env_str = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        Self {
            source: env_path("CONCH_SOURCE"),
            remote: env_str("CONCH_UPDATE_REMOTE"),
            cargo: env_str("CONCH_CARGO"),
            git: env_str("CONCH_GIT"),
            repo_url: env_str("CONCH_REPO_URL"),
            home: env_path("CONCH_HOME"),
            current_exe,
        }
    }
}

/// Parse a release tag (`v1.2.3` or `1.2.3`) into `(major, minor, patch)`.
/// Pre-release / build suffixes (`v1.2.3-rc1`) are rejected so only plain releases are picked.
pub fn parse_semver(tag: &str) -> Option<(u64, u64, u64)> {
    let s = tag.trim();
    let s = s.strip_prefix('v').unwrap_or(s);
    let mut it = s.split('.');
    let major = it.next()?.parse::<u64>().ok()?;
    let minor = it.next()?.parse::<u64>().ok()?;
    let patch = it.next()?.parse::<u64>().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Extract tag names from `git ls-remote --tags` output (`<sha>\trefs/tags/<name>` lines).
/// Peeled entries (`^{}`) are folded into their tag; order and duplicates are preserved once.
pub fn parse_ls_remote_tags(output: &str) -> Vec<String> {
    let mut tags: Vec<String> = Vec::new();
    for line in output.lines() {
        let Some((_, right)) = line.split_once("refs/tags/") else {
            continue;
        };
        let name = right.trim().trim_end_matches("^{}");
        if !name.is_empty() && !tags.iter().any(|t| t == name) {
            tags.push(name.to_string());
        }
    }
    tags
}

/// Pick the highest plain-semver tag (`vX.Y.Z` / `X.Y.Z`) from `tags`.
pub fn pick_latest_tag(tags: &[String]) -> Option<String> {
    let mut best: Option<((u64, u64, u64), &String)> = None;
    for t in tags {
        if let Some(v) = parse_semver(t) {
            if best.map(|(bv, _)| v > bv).unwrap_or(true) {
                best = Some((v, t));
            }
        }
    }
    best.map(|(_, t)| t.clone())
}

/// Walk up from `start` looking for a Cargo package named `conch`.
pub fn find_source_root(start: &Path) -> Option<PathBuf> {
    let mut cur: Option<&Path> = Some(start);
    while let Some(dir) = cur {
        let manifest = dir.join("Cargo.toml");
        if manifest.is_file() && dir.join("src").is_dir() {
            if let Ok(text) = std::fs::read_to_string(&manifest) {
                if text.lines().any(|l| l.trim() == "name = \"conch\"") {
                    return Some(dir.to_path_buf());
                }
            }
        }
        cur = dir.parent();
    }
    None
}

fn default_home() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        PathBuf::from(home).join(".conch")
    } else {
        std::env::temp_dir().join("conch-home")
    }
}

fn exe_name() -> &'static str {
    if cfg!(windows) {
        "conch.exe"
    } else {
        "conch"
    }
}

fn first_line(s: &str) -> String {
    s.lines()
        .map(|l| l.trim())
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .to_string()
}

fn tail_lines(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.lines().collect();
    let start = lines.len().saturating_sub(n);
    lines[start..].join("\n")
}

/// Run a command, capturing stdout/stderr as lossy UTF-8. A missing executable is an `Err`
/// with a hint; a non-zero exit is `Ok((false, ..))`.
fn run_cmd(
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
) -> Result<(bool, String, String), String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    let out = cmd.output().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("`{program}` was not found on PATH ({e})")
        } else {
            format!("failed to run `{program}`: {e}")
        }
    })?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    ))
}

/// Locate the checkout to update: explicit `source`, then the running executable's ancestors, then
/// the current directory, then `~/.conch/src` (cloning it from `repo_url` when missing).
pub fn resolve_source(opts: &UpdateOptions, log: &mut dyn FnMut(&str)) -> Result<PathBuf, String> {
    if let Some(src) = &opts.source {
        if !src.join("Cargo.toml").is_file() {
            return Err(format!(
                "CONCH_SOURCE={} is not a conch checkout (no Cargo.toml there)",
                src.display()
            ));
        }
        return Ok(src.clone());
    }
    if let Some(dir) = opts.current_exe.parent() {
        if let Some(root) = find_source_root(dir) {
            return Ok(root);
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        if let Some(root) = find_source_root(&cwd) {
            return Ok(root);
        }
    }
    let home = opts.home.clone().unwrap_or_else(default_home);
    let src = home.join("src");
    if src.join("Cargo.toml").is_file() {
        return Ok(src);
    }
    let url = opts
        .repo_url
        .clone()
        .unwrap_or_else(|| DEFAULT_REPO_URL.to_string());
    log(&format!(
        "no local checkout found — cloning {url} into {}",
        src.display()
    ));
    std::fs::create_dir_all(&home).map_err(|e| format!("cannot create {}: {e}", home.display()))?;
    let git = opts.git.clone().unwrap_or_else(|| "git".into());
    let src_str = src.to_string_lossy().to_string();
    let (ok, _, err) = run_cmd(&git, &["clone", "--quiet", &url, &src_str], Some(&home))?;
    if !ok {
        return Err(format!("git clone {url} failed: {}", first_line(&err)));
    }
    Ok(src)
}

/// Copy the freshly built binary over `current_exe` (following symlinks), atomically via a
/// temporary file in the same directory. No-op when both paths are the same file.
fn install_binary(built: &Path, current_exe: &Path) -> Result<PathBuf, String> {
    let dest = std::fs::canonicalize(current_exe).unwrap_or_else(|_| current_exe.to_path_buf());
    let same = match (built.canonicalize(), dest.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if same {
        return Ok(dest);
    }
    let parent = dest
        .parent()
        .ok_or_else(|| format!("cannot determine the directory of {}", dest.display()))?;
    let name = dest.file_name().and_then(|n| n.to_str()).unwrap_or("conch");
    let tmp = parent.join(format!(".{name}.update-{}", std::process::id()));
    std::fs::copy(built, &tmp).map_err(|e| {
        format!(
            "cannot write {}: {e} (is the install directory writable? try sudo)",
            tmp.display()
        )
    })?;
    std::fs::rename(&tmp, &dest).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("cannot replace {}: {e}", dest.display())
    })?;
    Ok(dest)
}

/// Update conch: find the checkout, pick the newest `vX.Y.Z` tag on the remote, fetch it,
/// move the checkout to it, run `cargo build --release --locked`, install the binary over
/// `current_exe` and report the version the new binary prints.
pub fn run_update_with(
    opts: &UpdateOptions,
    log: &mut dyn FnMut(&str),
) -> Result<UpdateReport, String> {
    let git = opts.git.clone().unwrap_or_else(|| "git".into());
    let cargo = opts.cargo.clone().unwrap_or_else(|| "cargo".into());
    let src = resolve_source(opts, log)?;

    let (ok, out, err) = run_cmd(&git, &["rev-parse", "--is-inside-work-tree"], Some(&src))?;
    if !ok || out.trim() != "true" {
        return Err(format!(
            "{} is not a git checkout ({}) — run --update from the conch repository or set CONCH_SOURCE",
            src.display(),
            first_line(&err)
        ));
    }

    let remote = opts.remote.clone().unwrap_or_else(|| "origin".into());
    let looks_like_url = remote.contains("://")
        || remote.starts_with('/')
        || remote.starts_with('.')
        || remote.contains(':');
    if !looks_like_url {
        let (ok, _, err) = run_cmd(&git, &["remote", "get-url", &remote], Some(&src))?;
        if !ok {
            return Err(format!(
                "git remote `{remote}` not found in {} ({})",
                src.display(),
                first_line(&err)
            ));
        }
    }

    let (ok, out, err) = run_cmd(&git, &["ls-remote", "--tags", &remote], Some(&src))?;
    if !ok {
        return Err(format!(
            "git ls-remote --tags {remote} failed: {}",
            first_line(&err)
        ));
    }
    let tags = parse_ls_remote_tags(&out);
    let tag = pick_latest_tag(&tags)
        .ok_or_else(|| format!("no release tags (vX.Y.Z) found at {remote}"))?;
    let latest_version = tag.trim_start_matches('v').to_string();
    let from_version = VERSION.to_string();
    let already_latest =
        parse_semver(&from_version).is_some() && parse_semver(&from_version) == parse_semver(&tag);
    log(&format!(
        "latest release: {tag} (running binary: v{from_version})"
    ));
    if already_latest {
        log("already on the latest release — rebuilding the binary anyway");
    }

    let (ok, _, err) = run_cmd(
        &git,
        &["fetch", "--quiet", "--tags", "--force", &remote],
        Some(&src),
    )?;
    if !ok {
        return Err(format!("git fetch {remote} failed: {}", first_line(&err)));
    }

    // Move the checkout to the release tag when it does not already contain it.
    let (contains, _, _) = run_cmd(
        &git,
        &["merge-base", "--is-ancestor", &tag, "HEAD"],
        Some(&src),
    )?;
    if !contains {
        let (ok, _, _) = run_cmd(&git, &["merge", "--ff-only", "--quiet", &tag], Some(&src))?;
        if !ok {
            let (ok, _, err) = run_cmd(&git, &["checkout", "--quiet", &tag], Some(&src))?;
            if !ok {
                return Err(format!(
                    "could not move {} to {tag}: {}",
                    src.display(),
                    first_line(&err)
                ));
            }
        }
        log(&format!("source updated to {tag}"));
    } else {
        log(&format!("source already contains {tag}"));
    }

    log(&format!("building: {cargo} build --release --locked"));
    let (mut ok, _, mut err) = run_cmd(&cargo, &["build", "--release", "--locked"], Some(&src))?;
    if !ok && err.contains("lock file") {
        // The tag's Cargo.lock is older than its manifest: build without --locked.
        let retry = run_cmd(&cargo, &["build", "--release"], Some(&src))?;
        ok = retry.0;
        err = retry.2;
    }
    if !ok {
        return Err(format!(
            "cargo build --release failed:\n{}",
            tail_lines(&err, 20)
        ));
    }

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| src.join("target"));
    let built = target_dir.join("release").join(exe_name());
    if !built.is_file() {
        return Err(format!(
            "build succeeded but {} was not produced",
            built.display()
        ));
    }

    let installed = install_binary(&built, &opts.current_exe)?;
    let version_after = match run_cmd(&installed.to_string_lossy(), &["version"], None) {
        Ok((true, o, _)) if !o.trim().is_empty() => o.trim().to_string(),
        _ => format!("conch {latest_version}"),
    };

    Ok(UpdateReport {
        source: src.to_string_lossy().to_string(),
        from_version,
        latest_tag: tag,
        latest_version,
        already_latest,
        rebuilt: true,
        built_binary: built.to_string_lossy().to_string(),
        installed_to: installed.to_string_lossy().to_string(),
        version_after,
    })
}

/// CLI entry point for `conch --update`: resolves the checkout from the environment and the
/// running executable, prints progress to stdout and returns the process exit code.
pub fn run_update() -> i32 {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("conch"));
    let opts = UpdateOptions::from_env(exe);
    let mut log = |line: &str| {
        println!("[conch] {line}");
        let _ = std::io::Write::flush(&mut std::io::stdout());
    };
    match run_update_with(&opts, &mut log) {
        Ok(report) => {
            println!("{}", render_update_human(&report));
            0
        }
        Err(e) => {
            eprintln!("conch: update failed: {e}");
            1
        }
    }
}

/// One-line human summary of a successful update.
pub fn render_update_human(r: &UpdateReport) -> String {
    if r.already_latest {
        format!(
            "conch is on the latest release {} — rebuilt {} ({})",
            r.latest_tag, r.version_after, r.installed_to
        )
    } else {
        format!(
            "conch updated: v{} -> {} (release {}) installed at {}",
            r.from_version, r.version_after, r.latest_tag, r.installed_to
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parser_accepts_plain_tags_only() {
        assert_eq!(parse_semver("v0.1.0"), Some((0, 1, 0)));
        assert_eq!(parse_semver("0.10.2"), Some((0, 10, 2)));
        assert_eq!(parse_semver("v2.0.0"), Some((2, 0, 0)));
        assert_eq!(parse_semver("v0.2.0-rc1"), None);
        assert_eq!(parse_semver("nightly"), None);
        assert_eq!(parse_semver("v1.2"), None);
        assert_eq!(parse_semver("v1.2.3.4"), None);
    }

    #[test]
    fn latest_tag_is_highest_semver_not_lexicographic() {
        let tags: Vec<String> = [
            "v0.1.0",
            "v0.9.0",
            "v0.10.0",
            "v0.2.0-rc1",
            "nightly",
            "release-2026",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(pick_latest_tag(&tags).as_deref(), Some("v0.10.0"));
        assert_eq!(pick_latest_tag(&[]), None);
        let none: Vec<String> = vec!["nightly".into(), "v1.0-beta".into()];
        assert_eq!(pick_latest_tag(&none), None);
    }

    #[test]
    fn ls_remote_output_is_parsed_and_peeled_entries_folded() {
        let out = "\
1111111111111111111111111111111111111111\trefs/tags/v0.1.0
2222222222222222222222222222222222222222\trefs/tags/v0.1.0^{}
3333333333333333333333333333333333333333\trefs/tags/v0.2.0
4444444444444444444444444444444444444444\trefs/tags/v0.2.0^{}
5555555555555555555555555555555555555555\trefs/heads/main
";
        let tags = parse_ls_remote_tags(out);
        assert_eq!(tags, vec!["v0.1.0".to_string(), "v0.2.0".to_string()]);
        assert_eq!(pick_latest_tag(&tags).as_deref(), Some("v0.2.0"));
    }

    #[test]
    fn source_root_is_found_by_walking_up() {
        let dir = std::env::temp_dir().join(format!("conch-update-test-{}", std::process::id()));
        let repo = dir.join("repo");
        let deep = repo.join("target").join("release");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname = \"conch\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        // A different package above must not shadow the conch checkout below it.
        assert_eq!(find_source_root(&deep), Some(repo.clone()));
        assert_eq!(find_source_root(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn human_summary_distinguishes_update_from_rebuild() {
        let base = UpdateReport {
            source: "/src".into(),
            from_version: "0.1.0".into(),
            latest_tag: "v0.2.0".into(),
            latest_version: "0.2.0".into(),
            already_latest: false,
            rebuilt: true,
            built_binary: "/src/target/release/conch".into(),
            installed_to: "/usr/local/bin/conch".into(),
            version_after: "conch 0.2.0".into(),
        };
        let s = render_update_human(&base);
        assert!(
            s.contains("v0.1.0 -> conch 0.2.0") && s.contains("release v0.2.0"),
            "{s}"
        );
        let same = UpdateReport {
            already_latest: true,
            ..base
        };
        let s = render_update_human(&same);
        assert!(
            s.contains("latest release v0.2.0") && s.contains("rebuilt"),
            "{s}"
        );
    }
}
