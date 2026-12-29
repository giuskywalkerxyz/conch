//! End-to-end tests for the two operator conveniences added on owner request:
//!
//! * `conch root <SESSION>` drops the operator straight into the root shell (auto-attach on a TTY).
//! * `conch --update` rebuilds the binary from the latest release tag pushed to the repository.
//!
//! Everything runs on loopback / in temp directories; `--update` is exercised against a throwaway
//! local git remote with a stub `cargo` so no network or real release build is needed.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_conch")
}

/// Spawn `conch listen --no-upgrade` on kernel-assigned ports (`:0`) and parse the bound
/// addresses from its startup summary. Returns `(child, listen_port, control_addr)`.
fn spawn_listener(dir: &Path) -> (KillOnDrop, u16, String) {
    let out_file = dir.join("listen.out");
    let out = std::fs::File::create(&out_file).expect("create listener stdout");
    let handler = KillOnDrop(
        Command::new(bin())
            .args([
                "listen",
                "--listen",
                "127.0.0.1:0",
                "--control",
                "127.0.0.1:0",
                "--log-dir",
                dir.join("logs").to_str().unwrap(),
                "--no-upgrade",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::from(out))
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn conch listen"),
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let text = std::fs::read_to_string(&out_file).unwrap_or_default();
        if let Some(line) = text.lines().find(|l| l.contains("[conch] listeners:")) {
            let field = |key: &str| {
                line.split(key)
                    .nth(1)
                    .and_then(|s| s.split('|').next())
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default()
            };
            let listen = field("listeners:");
            let control = field("control:");
            let port = listen
                .rsplit(':')
                .next()
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or_else(|| panic!("no listen port in startup summary: {line}"));
            assert!(
                !control.is_empty(),
                "no control addr in startup summary: {line}"
            );
            return (handler, port, control);
        }
        assert!(
            Instant::now() < deadline,
            "listener startup summary never appeared: {text}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn unique() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "conch-ur-{tag}-{}-{}",
            std::process::id(),
            unique()
        ));
        std::fs::create_dir_all(&p).expect("create temp dir");
        TempDir(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn write_exec(path: &Path, body: &str) {
    std::fs::write(path, body).expect("write script");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod +x");
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).to_string()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).to_string()
}

fn git(dir: &Path, args: &[&str]) -> Output {
    let o = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "conch test")
        .env("GIT_AUTHOR_EMAIL", "conch-test@example.invalid")
        .env("GIT_COMMITTER_NAME", "conch test")
        .env("GIT_COMMITTER_EMAIL", "conch-test@example.invalid")
        .output()
        .expect("run git");
    assert!(
        o.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    o
}

// ---------------------------------------------------------------------------------------------
// conch --update
// ---------------------------------------------------------------------------------------------

const FAKE_CARGO: &str = r#"#!/bin/sh
# Stub cargo for the --update test: records its arguments and "builds" target/release/conch.
echo "cargo $*" >> "$PWD/.fake-cargo.log"
case "$1" in
  build)
    mkdir -p "$PWD/target/release"
    ver="$(cat "$PWD/VERSION.txt" 2>/dev/null || echo 0.0.0)"
    cat > "$PWD/target/release/conch" <<EOS
#!/bin/sh
echo "conch $ver"
EOS
    chmod +x "$PWD/target/release/conch"
    exit 0
    ;;
esac
echo "fake cargo: unexpected arguments: $*" >&2
exit 1
"#;

/// Next minor version after `v` (`0.2.0` -> `0.3.0`), used as the "newer release" in tests so the
/// fixture keeps working when the crate version is bumped.
fn next_minor(v: &str) -> String {
    let mut it = v.split('.');
    let major = it.next().unwrap_or("0");
    let minor: u64 = it.next().unwrap_or("0").parse().unwrap_or(0);
    format!("{major}.{}.0", minor + 1)
}

/// Create a bare remote, a seed clone that tags `v{version}`, and a second checkout cloned at it.
/// Returns `(remote, seed, checkout)`.
fn make_release_repos(root: &Path, version: &str) -> (PathBuf, PathBuf, PathBuf) {
    let remote = root.join("remote.git");
    let seed = root.join("seed");
    let checkout = root.join("checkout");
    std::fs::create_dir_all(&remote).unwrap();
    git(&remote, &["init", "--bare", "--quiet", "-b", "main"]);

    std::fs::create_dir_all(&seed).unwrap();
    git(&seed, &["init", "--quiet", "-b", "main"]);
    std::fs::write(seed.join("VERSION.txt"), format!("{version}\n")).unwrap();
    std::fs::write(
        seed.join("Cargo.toml"),
        format!("[package]\nname = \"conch\"\nversion = \"{version}\"\nedition = \"2021\"\n"),
    )
    .unwrap();
    git(&seed, &["add", "."]);
    git(
        &seed,
        &["commit", "--quiet", "-m", &format!("release {version}")],
    );
    git(
        &seed,
        &[
            "tag",
            "-a",
            &format!("v{version}"),
            "-m",
            &format!("v{version}"),
        ],
    );
    git(
        &seed,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    git(&seed, &["push", "--quiet", "origin", "main", "--tags"]);

    git(
        root,
        &[
            "clone",
            "--quiet",
            remote.to_str().unwrap(),
            checkout.to_str().unwrap(),
        ],
    );
    (remote, seed, checkout)
}

#[test]
fn update_flag_rebuilds_binary_from_latest_release_tag() {
    let dir = TempDir::new("update");
    let root = dir.path();
    let cur = env!("CARGO_PKG_VERSION");
    let next = next_minor(cur);
    let (_remote, seed, checkout) = make_release_repos(root, cur);

    let fake_cargo = root.join("fake-cargo");
    write_exec(&fake_cargo, FAKE_CARGO);

    // A copy of the real binary: this is the file `--update` must replace.
    let bindir = root.join("bin");
    std::fs::create_dir_all(&bindir).unwrap();
    let installed = bindir.join("conch");
    std::fs::copy(bin(), &installed).unwrap();
    std::fs::set_permissions(&installed, std::fs::Permissions::from_mode(0o755)).unwrap();

    // ---- 1) Already on the latest release: still rebuilds, binary is refreshed.
    let o = Command::new(&installed)
        .arg("--update")
        .env("CONCH_SOURCE", &checkout)
        .env("CONCH_CARGO", &fake_cargo)
        .env_remove("CARGO_TARGET_DIR")
        .stdin(Stdio::null())
        .output()
        .expect("run conch --update");
    let so = out(&o);
    assert!(
        o.status.success(),
        "first --update failed: {}\n{so}",
        err(&o)
    );
    assert!(
        so.contains(&format!("latest release: v{cur}")),
        "stdout: {so}"
    );
    assert!(so.contains("already on the latest release"), "stdout: {so}");
    assert!(
        so.contains(&format!("conch is on the latest release v{cur}")),
        "stdout: {so}"
    );
    let log = std::fs::read_to_string(checkout.join(".fake-cargo.log")).expect("cargo log");
    assert!(
        log.contains("cargo build --release --locked"),
        "cargo log: {log}"
    );
    // The installed binary is now the freshly built one.
    let v = Command::new(&installed).arg("version").output().unwrap();
    assert_eq!(out(&v).trim(), format!("conch {cur}"));

    // ---- 2) A newer release tag is pushed: --update moves the checkout to it and replaces the binary.
    std::fs::write(seed.join("VERSION.txt"), format!("{next}\n")).unwrap();
    std::fs::write(
        seed.join("Cargo.toml"),
        format!("[package]\nname = \"conch\"\nversion = \"{next}\"\nedition = \"2021\"\n"),
    )
    .unwrap();
    git(&seed, &["add", "."]);
    git(
        &seed,
        &["commit", "--quiet", "-m", &format!("release {next}")],
    );
    git(
        &seed,
        &["tag", "-a", &format!("v{next}"), "-m", &format!("v{next}")],
    );
    git(&seed, &["push", "--quiet", "origin", "main", "--tags"]);
    // A newer pre-release tag must not win over the plain release.
    git(&seed, &["tag", "v0.9.0-rc1"]);
    git(&seed, &["push", "--quiet", "origin", "v0.9.0-rc1"]);

    std::fs::copy(bin(), &installed).unwrap();
    std::fs::set_permissions(&installed, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::remove_file(checkout.join(".fake-cargo.log")).unwrap();

    let o = Command::new(&installed)
        .arg("--update")
        .env("CONCH_SOURCE", &checkout)
        .env("CONCH_CARGO", &fake_cargo)
        .env_remove("CARGO_TARGET_DIR")
        .stdin(Stdio::null())
        .output()
        .expect("run conch --update");
    let so = out(&o);
    assert!(o.status.success(), "--update failed: {}\n{so}", err(&o));
    assert!(
        so.contains(&format!("latest release: v{next}")),
        "stdout: {so}"
    );
    assert!(
        so.contains(&format!("source updated to v{next}")),
        "stdout: {so}"
    );
    assert!(so.contains("conch updated:"), "stdout: {so}");
    assert!(so.contains(&format!("release v{next}")), "stdout: {so}");
    let head = git(&checkout, &["describe", "--tags", "--exact-match"]);
    assert_eq!(
        out(&head).trim(),
        format!("v{next}"),
        "checkout not on the release tag"
    );
    let log = std::fs::read_to_string(checkout.join(".fake-cargo.log")).expect("cargo log");
    assert!(
        log.contains("cargo build --release --locked"),
        "cargo log: {log}"
    );
    let v = Command::new(&installed).arg("version").output().unwrap();
    assert_eq!(out(&v).trim(), format!("conch {next}"));

    // ---- 3) A directory that is not a git checkout is a clean runtime error (exit 1).
    let not_git = root.join("not-git");
    std::fs::create_dir_all(not_git.join("src")).unwrap();
    std::fs::write(not_git.join("Cargo.toml"), "[package]\nname = \"conch\"\n").unwrap();
    let o = Command::new(bin())
        .arg("--update")
        .env("CONCH_SOURCE", &not_git)
        .env("CONCH_CARGO", &fake_cargo)
        .stdin(Stdio::null())
        .output()
        .expect("run conch --update");
    assert_eq!(o.status.code(), Some(1), "stdout: {}", out(&o));
    assert!(
        err(&o).contains("not a git checkout"),
        "stderr: {}",
        err(&o)
    );
}

// ---------------------------------------------------------------------------------------------
// conch root: auto-attach into the root shell
// ---------------------------------------------------------------------------------------------

/// Lab: `conch listen --no-upgrade` + mock shell whose PATH starts with a directory holding a
/// fake `sudo` and a fake `id`, so `conch root` escalates and believes the session is root.
struct Lab {
    _dir: TempDir,
    _handler: KillOnDrop,
    _shell: KillOnDrop,
    ctrl: String,
}

impl Lab {
    fn start() -> Self {
        let dir = TempDir::new("lab");
        let fakebin = dir.path().join("fakebin");
        std::fs::create_dir_all(&fakebin).unwrap();
        // Fake sudo: NOPASSWD ALL, `sudo -n id` proves root, `sudo -n /bin/sh` opens a shell.
        write_exec(
            &fakebin.join("sudo"),
            r#"#!/bin/sh
case "$*" in
  "-V") echo "Sudo version 1.9.5p2" ;;
  "-n -l") echo "(ALL : ALL) NOPASSWD: ALL" ;;
  "-n id") echo "uid=0(root) gid=0(root) groups=0(root)" ;;
  "-n /bin/sh"|"-n /bin/bash") exec /bin/sh ;;
  *) echo "uid=0(root) gid=0(root) groups=0(root)" ;;
esac
"#,
        );
        // Fake id: reports a full root shell so the escalation is considered session-root.
        write_exec(
            &fakebin.join("id"),
            r#"#!/bin/sh
case "$*" in
  "-u") echo 0 ;;
  *) echo "uid=0(root) gid=0(root) groups=0(root)" ;;
esac
"#,
        );

        let (handler, listen_port, ctrl) = spawn_listener(dir.path());

        // Mock shell: TCP client bridged to /bin/sh, with the fake bin dir first in PATH.
        let path = format!(
            "{}:{}",
            fakebin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let shell = spawn_mock_shell(listen_port, &path);

        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let o = Command::new(bin())
                .args(["ls", "--json"])
                .env("CONCH_CONTROL", &ctrl)
                .output()
                .expect("run ls");
            let text = out(&o);
            if text.contains("\"id\"")
                && text.contains("\"user\"")
                && !text.contains("\"user\": \"\"")
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "session was never probed: {text}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }

        Lab {
            _dir: dir,
            _handler: handler,
            _shell: shell,
            ctrl,
        }
    }
}

fn spawn_mock_shell(port: u16, path: &str) -> KillOnDrop {
    let deadline = Instant::now() + Duration::from_secs(10);
    let stream = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => break s,
            Err(e) => {
                assert!(Instant::now() < deadline, "mock shell connect: {e}");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };
    let mut sh = Command::new("/bin/sh")
        .env("PATH", path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn /bin/sh");
    let mut sh_in = sh.stdin.take().expect("sh stdin");
    let mut sh_out = sh.stdout.take().expect("sh stdout");
    let mut sock_r = stream.try_clone().expect("clone socket");
    let mut sock_w = stream;
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match sock_r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if sh_in.write_all(&buf[..n]).is_err() || sh_in.flush().is_err() {
                        break;
                    }
                }
            }
        }
    });
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match sh_out.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if sock_w.write_all(&buf[..n]).is_err() || sock_w.flush().is_err() {
                        break;
                    }
                }
            }
        }
    });
    KillOnDrop(sh)
}

#[test]
fn root_prints_report_and_skips_attach_with_no_attach() {
    let lab = Lab::start();
    let o = Command::new(bin())
        .args(["root", "s1", "--no-attach"])
        .env("CONCH_CONTROL", &lab.ctrl)
        .stdin(Stdio::null())
        .output()
        .expect("run conch root");
    let so = out(&o);
    assert!(o.status.success(), "root failed: {}\n{so}", err(&o));
    assert!(so.contains("ROOT on s1"), "stdout: {so}");
    assert!(!so.contains("dropping into the root shell"), "stdout: {so}");
}

#[test]
fn root_drops_into_the_root_shell_automatically_on_a_tty() {
    let lab = Lab::start();
    // Drive `conch root s1` under a real pseudo-terminal: it must escalate, attach by itself,
    // relay our input to the (root) shell, and detach on Ctrl-] with exit code 0.
    let py = r#"
import os, pty, select, subprocess, sys, time
binp, ctrl = sys.argv[1], sys.argv[2]
env = dict(os.environ, CONCH_CONTROL=ctrl)
master, slave = pty.openpty()
p = subprocess.Popen([binp, "root", "s1"], stdin=slave, stdout=slave, stderr=subprocess.PIPE, env=env, close_fds=True)
os.close(slave)
buf = b""
deadline = time.time() + 45
sent = False
while time.time() < deadline:
    r, _, _ = select.select([master], [], [], 0.3)
    if r:
        try:
            buf += os.read(master, 65536)
        except OSError:
            break
    if not sent and b"dropping into the root shell" in buf:
        time.sleep(0.4)
        os.write(master, b"echo auto-attach-$((40+2))\n")
        sent = True
    if sent and b"auto-attach-42" in buf.split(b"echo auto-attach-$((40+2))", 1)[-1]:
        time.sleep(0.3)
        os.write(master, b"\x1d")
        break
rc = p.wait(timeout=10)
err = p.stderr.read().decode(errors="replace")
os.close(master)
text = buf.decode(errors="replace")
print("RC", rc)
print("ATTACHED", "dropping into the root shell" in text)
print("ROOT", "ROOT on s1" in text)
print("RAN", "auto-attach-42" in text.split("echo auto-attach-$((40+2))", 1)[-1])
print("STDERR", err.strip().replace("\n", " | "))
"#;
    let o = Command::new("python3")
        .args(["-c", py, bin(), &lab.ctrl])
        .stdin(Stdio::null())
        .output()
        .expect("run python3 pty driver");
    assert!(o.status.success(), "pty driver failed: {}", err(&o));
    let so = out(&o);
    assert!(so.contains("RC 0"), "driver output: {so}\n{}", err(&o));
    assert!(so.contains("ROOT True"), "driver output: {so}");
    assert!(so.contains("ATTACHED True"), "driver output: {so}");
    assert!(so.contains("RAN True"), "driver output: {so}");
}

#[test]
fn root_upgrades_the_root_shell_to_a_full_tty() {
    let lab = Lab::start();
    // The lab session starts as a basic shell (--no-upgrade) and the fake `id` reports root.
    let o = Command::new(bin())
        .args(["root", "s1", "--no-attach", "--json"])
        .env("CONCH_CONTROL", &lab.ctrl)
        .stdin(Stdio::null())
        .output()
        .expect("run conch root");
    let so = out(&o);
    assert!(o.status.success(), "root failed: {}\n{so}", err(&o));
    let v: serde_json::Value = serde_json::from_str(&so).expect("root --json is JSON");
    assert_eq!(v["root"], true, "{so}");
    assert_eq!(v["session_root"], true, "{so}");
    assert_eq!(
        v["root_tty"], true,
        "root shell was not upgraded to a TTY: {so}"
    );

    // The session itself is now a PTY session: `conch ls` reports tty + shell=pty.
    let ls = Command::new(bin())
        .args(["ls", "--json"])
        .env("CONCH_CONTROL", &lab.ctrl)
        .output()
        .expect("run ls");
    let lv: serde_json::Value = serde_json::from_str(&out(&ls)).expect("ls JSON");
    let s = &lv["sessions"][0];
    assert_eq!(s["tty"], true, "session tty flag: {lv}");
    assert_eq!(s["shell"], "pty", "session shell: {lv}");

    // Commands now run inside the root TTY shell (a pty device, not "not a tty").
    let o = Command::new(bin())
        .args(["run", "s1", "tty; echo tty-shell-ok"])
        .env("CONCH_CONTROL", &lab.ctrl)
        .stdin(Stdio::null())
        .output()
        .expect("run conch run");
    let txt = out(&o);
    assert!(o.status.success(), "run failed: {}", err(&o));
    assert!(
        txt.contains("/dev/"),
        "expected a pty device from `tty`: {txt}"
    );
    assert!(txt.contains("tty-shell-ok"), "{txt}");

    // The human report mentions the full-TTY root shell as well.
    let lab2 = Lab::start();
    let o = Command::new(bin())
        .args(["root", "s1", "--no-attach"])
        .env("CONCH_CONTROL", &lab2.ctrl)
        .stdin(Stdio::null())
        .output()
        .expect("run conch root");
    let so = out(&o);
    assert!(o.status.success(), "root failed: {}\n{so}", err(&o));
    assert!(so.contains("full TTY (pty)"), "stdout: {so}");
}
