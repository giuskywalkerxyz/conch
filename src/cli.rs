//! Command-line front end for `conch` (clap derive).
//!
//! Exit codes: `0` success, `1` runtime/vector error, `2` usage error. Errors go to stderr,
//! machine output (`--json`, `--out`) to stdout/files.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::client::{default_addr, session_from_get, transcript_from_get, ControlClient};
use crate::handler::{run_listener, ListenConfig};
use crate::payloads::{by_name, names, payloads, validate_host};
use crate::privesc;
use crate::protocol::{DEFAULT_CONTROL, DEFAULT_LISTEN, DEFAULT_LOG_DIR};
use crate::version::VERSION;

/// Shared `--connect ADDR` option for client subcommands (default: `CONCH_CONTROL` or
/// `127.0.0.1:31337`).
#[derive(Args, Debug, Clone)]
struct ClientArgs {
    /// Control API address of `conch listen`
    #[arg(long, value_name = "ADDR", default_value_t = default_addr())]
    connect: String,
}

impl ClientArgs {
    fn client(&self) -> ControlClient {
        ControlClient::new(&self.connect)
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "conch",
    version = VERSION,
    about = "AI-native reverse shell handler with a privilege-escalation copilot over MCP",
    arg_required_else_help = true
)]
struct Cli {
    /// Suppress the startup banner (also skipped automatically when stderr is not a terminal)
    #[arg(short, long, global = true)]
    quiet: bool,
    /// Rebuild the binary from the latest release pushed to GitHub, then exit
    #[arg(long, global = true)]
    update: bool,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start reverse-shell listeners and the control API
    Listen(ListenArgs),
    /// List live sessions
    Ls(LsArgs),
    /// Run a command in a session and print its captured output
    Run(RunArgs),
    /// Attach to a session interactively (detach with Ctrl-])
    Attach(AttachArgs),
    /// Print the last lines of a session transcript
    Read(ReadArgs),
    /// Run privilege-escalation enumeration checks
    Enum(EnumArgs),
    /// Enumerate and rank privilege-escalation candidates
    Analyze(AnalyzeArgs),
    /// Autonomously escalate to root: enumerate, execute exploit candidates and get a root shell
    Root(RootArgs),
    /// Retry the full-TTY (PTY) upgrade of a session
    Upgrade(UpgradeArgs),
    /// Upload a local file to a session
    Upload(UploadArgs),
    /// Download a remote file from a session
    Download(DownloadArgs),
    /// Write a Markdown session report
    Report(ReportArgs),
    /// Disconnect a session
    Kill(KillArgs),
    /// Generate reverse-shell one-liners
    Payloads(PayloadsArgs),
    /// Run the MCP stdio server for AI clients
    Mcp(ClientArgs),
    /// Print the version
    Version,
}

#[derive(Args, Debug)]
struct ListenArgs {
    /// Address to listen on for reverse shells (repeatable)
    #[arg(long, value_name = "ADDR", default_value = DEFAULT_LISTEN)]
    listen: Vec<String>,
    /// Address for the local control API
    #[arg(long, value_name = "ADDR", default_value = DEFAULT_CONTROL)]
    control: String,
    /// Directory for per-session log files
    #[arg(long, value_name = "DIR", default_value = DEFAULT_LOG_DIR)]
    log_dir: PathBuf,
    /// Disable the automatic PTY upgrade of Unix shells
    #[arg(long = "no-upgrade")]
    no_upgrade: bool,
    /// Autonomously escalate every new Unix session to root on connect
    #[arg(long = "auto-root")]
    auto_root: bool,
}

#[derive(Args, Debug)]
struct LsArgs {
    #[command(flatten)]
    client: ClientArgs,
    /// Print machine-readable JSON
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct RunArgs {
    /// Session id (e.g. s1)
    session: String,
    /// Command to run on the target
    command: String,
    /// Command timeout in milliseconds (100-600000)
    #[arg(long, value_name = "N")]
    timeout_ms: Option<u64>,
    /// Print machine-readable JSON
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    client: ClientArgs,
}

#[derive(Args, Debug)]
struct AttachArgs {
    /// Session id (e.g. s1)
    session: String,
    #[command(flatten)]
    client: ClientArgs,
}

#[derive(Args, Debug)]
struct ReadArgs {
    /// Session id (e.g. s1)
    session: String,
    /// Number of trailing lines to print
    #[arg(long, value_name = "N")]
    lines: Option<usize>,
    #[command(flatten)]
    client: ClientArgs,
}

#[derive(Args, Debug)]
struct EnumArgs {
    /// Session id (e.g. s1)
    session: String,
    /// Comma-separated checks (identity,system,sudo,suid,capabilities,cron,writable,environment,processes,network,home,history,pkexec)
    #[arg(long, value_name = "a,b", value_delimiter = ',')]
    checks: Vec<String>,
    /// Print machine-readable JSON
    #[arg(long)]
    json: bool,
    /// Also write the JSON report to this file
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
    #[command(flatten)]
    client: ClientArgs,
}

#[derive(Args, Debug)]
struct AnalyzeArgs {
    /// Session id (e.g. s1)
    session: String,
    /// Print machine-readable JSON
    #[arg(long)]
    json: bool,
    /// Also write the JSON analysis to this file
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
    #[command(flatten)]
    client: ClientArgs,
}

#[derive(Args, Debug)]
struct RootArgs {
    /// Session id (e.g. s1)
    session: String,
    /// Print machine-readable JSON
    #[arg(long)]
    json: bool,
    /// Also write the JSON escalation report to this file
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
    /// Per-attempt verification timeout in milliseconds (500-120000)
    #[arg(long, value_name = "N")]
    timeout_ms: Option<u64>,
    /// Maximum number of exploit candidates to execute
    #[arg(long, value_name = "N", default_value_t = 40)]
    max_attempts: usize,
    /// Do not attach to the root shell after escalating (only print the report)
    #[arg(long)]
    no_attach: bool,
    #[command(flatten)]
    client: ClientArgs,
}

#[derive(Args, Debug)]
struct UpgradeArgs {
    /// Session id (e.g. s1)
    session: String,
    /// Print machine-readable JSON
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    client: ClientArgs,
}

#[derive(Args, Debug)]
struct UploadArgs {
    /// Session id (e.g. s1)
    session: String,
    /// Local file to send
    local: String,
    /// Destination path on the target
    remote: String,
    #[command(flatten)]
    client: ClientArgs,
}

#[derive(Args, Debug)]
struct DownloadArgs {
    /// Session id (e.g. s1)
    session: String,
    /// Remote file on the target
    remote: String,
    /// Local destination path
    local: String,
    #[command(flatten)]
    client: ClientArgs,
}

#[derive(Args, Debug)]
struct ReportArgs {
    /// Session id (e.g. s1)
    session: String,
    /// Write the Markdown report to this file instead of only stdout
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
    #[command(flatten)]
    client: ClientArgs,
}

#[derive(Args, Debug)]
struct KillArgs {
    /// Session id (e.g. s1)
    session: String,
    #[command(flatten)]
    client: ClientArgs,
}

#[derive(Args, Debug)]
struct PayloadsArgs {
    /// Callback host the target can reach
    #[arg(long, value_name = "HOST")]
    host: String,
    /// Callback port of the conch listener
    #[arg(long, value_name = "PORT")]
    port: u16,
    /// Platform filter
    #[arg(long, value_name = "OS", value_parser = ["unix", "windows", "all"], default_value = "all")]
    os: String,
    /// Print only this payload's command (e.g. bash, python3, powershell)
    #[arg(long, value_name = "NAME")]
    shell: Option<String>,
}

/// Entry point called by `main`. Returns the process exit code.
pub async fn run(args: Vec<String>) -> i32 {
    let argv = std::iter::once("conch".to_string()).chain(args);
    let cli = match Cli::try_parse_from(argv) {
        Ok(c) => c,
        Err(e) => {
            use clap::error::ErrorKind;
            let _ = e.print();
            return match e.kind() {
                // Help/version and "no arguments" all print usage and exit 0.
                ErrorKind::DisplayHelp
                | ErrorKind::DisplayVersion
                | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => 0,
                _ => 2,
            };
        }
    };
    crate::banner::print_startup(cli.quiet);
    if cli.update {
        return crate::update::run_update();
    }
    match cli.command {
        Some(cmd) => dispatch(cmd).await,
        None => {
            use clap::CommandFactory;
            let _ = Cli::command().print_help();
            println!();
            0
        }
    }
}

async fn dispatch(command: Commands) -> i32 {
    match command {
        Commands::Listen(a) => {
            let cfg = ListenConfig {
                listen: a.listen,
                control: a.control,
                log_dir: a.log_dir,
                auto_upgrade: !a.no_upgrade,
                auto_root: a.auto_root,
            };
            match run_listener(cfg).await {
                Ok(()) => 0,
                Err(e) => fail(&e),
            }
        }
        Commands::Ls(a) => cmd_ls(a).await,
        Commands::Run(a) => cmd_run(a).await,
        Commands::Attach(a) => match a.client.client().attach(&a.session).await {
            Ok(()) => 0,
            Err(e) => fail(&e),
        },
        Commands::Read(a) => cmd_read(a).await,
        Commands::Enum(a) => cmd_enum(a).await,
        Commands::Analyze(a) => cmd_analyze(a).await,
        Commands::Root(a) => cmd_root(a).await,
        Commands::Upgrade(a) => cmd_upgrade(a).await,
        Commands::Upload(a) => cmd_upload(a).await,
        Commands::Download(a) => cmd_download(a).await,
        Commands::Report(a) => cmd_report(a).await,
        Commands::Kill(a) => cmd_kill(a).await,
        Commands::Payloads(a) => cmd_payloads(a),
        Commands::Mcp(a) => crate::mcp::run_mcp(a.connect).await,
        Commands::Version => {
            println!("conch {}", VERSION);
            0
        }
    }
}

/// Print a runtime error to stderr and return exit code 1.
fn fail(msg: &str) -> i32 {
    eprintln!("conch: {msg}");
    1
}

fn write_out(path: &PathBuf, content: &str) -> Result<(), String> {
    std::fs::write(path, content).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn pretty<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| "null".to_string())
}

fn ensure_newline(s: &str) -> String {
    if s.ends_with('\n') || s.is_empty() {
        s.to_string()
    } else {
        format!("{s}\n")
    }
}

async fn cmd_ls(a: LsArgs) -> i32 {
    let sessions = match a.client.client().list().await {
        Ok(s) => s,
        Err(e) => return fail(&e),
    };
    if a.json {
        println!("{}", pretty(&serde_json::json!({ "sessions": sessions })));
        return 0;
    }
    if sessions.is_empty() {
        println!("no active sessions");
        return 0;
    }
    let headers = [
        "ID",
        "OS",
        "USER",
        "HOST",
        "SHELL",
        "PEER",
        "CMD",
        "LAST SEEN",
    ];
    let rows: Vec<[String; 8]> = sessions
        .iter()
        .map(|s| {
            [
                s.id.clone(),
                s.os.clone(),
                dash(&s.user),
                dash(&s.host),
                format!("{}{}", dash(&s.shell), if s.upgraded { "*" } else { "" }),
                dash(&s.peer),
                s.commands.to_string(),
                crate::util::format_utc(s.last_activity),
            ]
        })
        .collect();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for r in &rows {
        for (i, c) in r.iter().enumerate() {
            widths[i] = widths[i].max(c.chars().count());
        }
    }
    let mut line = String::new();
    for (i, h) in headers.iter().enumerate() {
        line.push_str(&format!("{:<w$}  ", h, w = widths[i]));
    }
    println!("{}", line.trim_end());
    for r in &rows {
        let mut line = String::new();
        for (i, c) in r.iter().enumerate() {
            line.push_str(&format!("{:<w$}  ", c, w = widths[i]));
        }
        println!("{}", line.trim_end());
    }
    0
}

fn dash(s: &str) -> String {
    if s.trim().is_empty() {
        "-".to_string()
    } else {
        s.trim().to_string()
    }
}

async fn cmd_run(a: RunArgs) -> i32 {
    let res = match a
        .client
        .client()
        .run(&a.session, &a.command, a.timeout_ms)
        .await
    {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    if a.json {
        println!("{}", pretty(&res));
    } else {
        print!("{}", ensure_newline(&res.output));
        if res.timed_out {
            eprintln!(
                "conch: command timed out after {} ms — partial output shown",
                res.duration_ms
            );
        }
    }
    0
}

async fn cmd_read(a: ReadArgs) -> i32 {
    let text = match a.client.client().read(&a.session, a.lines).await {
        Ok(t) => t,
        Err(e) => return fail(&e),
    };
    print!("{}", ensure_newline(&text));
    0
}

async fn cmd_enum(a: EnumArgs) -> i32 {
    let checks = if a.checks.is_empty() {
        None
    } else {
        Some(a.checks.clone())
    };
    let report = match privesc::enumerate(&a.client.client(), &a.session, checks).await {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    let json = pretty(&report);
    if let Some(out) = &a.out {
        if let Err(e) = write_out(out, &ensure_newline(&json)) {
            return fail(&e);
        }
    }
    if a.json {
        println!("{json}");
    } else {
        print!("{}", privesc::render_enum_human(&report));
        if let Some(out) = &a.out {
            println!("\nJSON report written to {}", out.display());
        }
    }
    0
}

async fn cmd_analyze(a: AnalyzeArgs) -> i32 {
    let report = match privesc::enumerate(&a.client.client(), &a.session, None).await {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    let analysis = privesc::analyze(&report);
    let json = pretty(&analysis);
    if let Some(out) = &a.out {
        if let Err(e) = write_out(out, &ensure_newline(&json)) {
            return fail(&e);
        }
    }
    if a.json {
        println!("{json}");
    } else {
        print!("{}", privesc::render_analysis_human(&analysis));
        if let Some(out) = &a.out {
            println!("\nJSON analysis written to {}", out.display());
        }
    }
    0
}

async fn cmd_root(a: RootArgs) -> i32 {
    let client = a.client.client();
    let mut opts = crate::autopwn::EscalateOptions::default();
    if let Some(ms) = a.timeout_ms {
        opts.verify_timeout_ms = ms.clamp(500, 120_000);
    }
    opts.max_attempts = a.max_attempts.max(1);
    let esc = match crate::autopwn::escalate(&client, &a.session, &opts).await {
        Ok(e) => e,
        Err(e) => return fail(&e),
    };
    let json = pretty(&esc);
    if let Some(out) = &a.out {
        if let Err(e) = write_out(out, &ensure_newline(&json)) {
            return fail(&e);
        }
    }
    if a.json {
        println!("{json}");
    } else {
        if esc.root {
            // Celebratory PWNED figlet the moment root is actually obtained. Colored only on a
            // terminal (NO_COLOR / TERM=dumb respected); never printed in --json mode.
            let color = crate::banner::pwned_color_enabled(std::io::IsTerminal::is_terminal(
                &std::io::stdout(),
            ));
            crate::banner::print_pwned(&a.session, color);
        }
        print!("{}", crate::autopwn::render_escalation_human(&esc));
        if let Some(out) = &a.out {
            println!("\nJSON escalation written to {}", out.display());
        }
    }
    if !esc.root {
        return 1;
    }
    // Drop the operator straight into the root shell: after a successful escalation attach to the
    // session interactively (same raw relay as `conch attach`, detach with Ctrl-]). Only when
    // both ends are a terminal and not in machine-output mode; `--no-attach` skips it.
    let interactive = !a.json
        && !a.no_attach
        && std::io::IsTerminal::is_terminal(&std::io::stdin())
        && std::io::IsTerminal::is_terminal(&std::io::stdout());
    if interactive && esc.session_root {
        println!(
            "\n[conch] dropping into the root shell on {} — press Ctrl-] to detach\n",
            a.session
        );
        if let Err(e) = a.client.client().attach(&a.session).await {
            return fail(&e);
        }
    } else if interactive && !esc.session_root {
        eprintln!(
            "\n[conch] root was verified but the session shell is not root — not attaching (see notes)"
        );
    }
    0
}

async fn cmd_upgrade(a: UpgradeArgs) -> i32 {
    match a.client.client().upgrade(&a.session).await {
        Ok(v) => {
            if a.json {
                println!("{}", pretty(&v));
                0
            } else {
                let tty = v.get("tty").and_then(|x| x.as_bool()).unwrap_or(false);
                let upgraded = v.get("upgraded").and_then(|x| x.as_bool()).unwrap_or(false);
                let shell = v.get("shell").and_then(|x| x.as_str()).unwrap_or("?");
                if tty {
                    println!(
                        "{} is a full TTY (shell: {shell}, {}).",
                        a.session,
                        if upgraded {
                            "upgraded now"
                        } else {
                            "was already a TTY"
                        }
                    );
                    0
                } else {
                    eprintln!("conch: {} is still a basic shell (no PTY launcher available on the target)", a.session);
                    1
                }
            }
        }
        Err(e) => fail(&e),
    }
}

async fn cmd_report(a: ReportArgs) -> i32 {
    let client = a.client.client();
    let report = match privesc::enumerate(&client, &a.session, None).await {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    let analysis = privesc::analyze(&report);
    let data = match client.get(&a.session).await {
        Ok(d) => d,
        Err(e) => return fail(&e),
    };
    let info = match session_from_get(&data) {
        Ok(i) => i,
        Err(_) => crate::protocol::SessionInfo {
            id: a.session.clone(),
            ..Default::default()
        },
    };
    let transcript = transcript_from_get(&data);
    let md = privesc::render_report(&info, &report, &analysis, &transcript);
    if let Some(out) = &a.out {
        if let Err(e) = write_out(out, &md) {
            return fail(&e);
        }
    }
    print!("{md}");
    0
}

async fn cmd_upload(a: UploadArgs) -> i32 {
    match a
        .client
        .client()
        .upload(&a.session, &a.local, &a.remote)
        .await
    {
        Ok(r) => {
            println!(
                "uploaded {} bytes to {} on session {} (from {})",
                r.bytes, r.remote_path, r.session, r.local_path
            );
            0
        }
        Err(e) => fail(&e),
    }
}

async fn cmd_download(a: DownloadArgs) -> i32 {
    match a
        .client
        .client()
        .download(&a.session, &a.remote, &a.local)
        .await
    {
        Ok(r) => {
            println!(
                "downloaded {} bytes from {} on session {} to {}",
                r.bytes, r.remote_path, r.session, r.local_path
            );
            0
        }
        Err(e) => fail(&e),
    }
}

async fn cmd_kill(a: KillArgs) -> i32 {
    match a.client.client().kill(&a.session).await {
        Ok(_) => {
            println!("killed session {}", a.session);
            0
        }
        Err(e) => fail(&e),
    }
}

fn cmd_payloads(a: PayloadsArgs) -> i32 {
    let host = match validate_host(&a.host) {
        Ok(h) => h,
        Err(e) => return fail(&e),
    };
    if a.port == 0 {
        return fail("port must be between 1 and 65535");
    }
    let list = payloads(host, a.port, Some(&a.os));
    if let Some(shell) = &a.shell {
        let found = by_name(&list, shell);
        if found.is_empty() {
            eprintln!(
                "conch: unknown shell '{shell}' for os={} (available: {})",
                a.os,
                names(&list).join(", ")
            );
            return 1;
        }
        for p in found {
            println!("{}", p.command);
        }
        return 0;
    }
    // Table: NAME  OS  COMMAND
    let headers = ["NAME", "OS", "COMMAND"];
    let rows: Vec<[String; 3]> = list
        .iter()
        .map(|p| [p.name.clone(), p.os.clone(), p.command.clone()])
        .collect();
    let w0 = rows
        .iter()
        .map(|r| r[0].len())
        .max()
        .unwrap_or(0)
        .max(headers[0].len());
    let w1 = rows
        .iter()
        .map(|r| r[1].len())
        .max()
        .unwrap_or(0)
        .max(headers[1].len());
    println!("{:<w0$}  {:<w1$}  {}", headers[0], headers[1], headers[2]);
    for r in &rows {
        println!("{:<w0$}  {:<w1$}  {}", r[0], r[1], r[2]);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("conch").chain(args.iter().copied()))
    }

    #[test]
    fn parses_every_subcommand_with_spec_defaults() {
        let cli = parse(&["listen"]).unwrap();
        match cli.command.unwrap() {
            Commands::Listen(a) => {
                assert_eq!(a.listen, vec!["0.0.0.0:4444".to_string()]);
                assert_eq!(a.control, "127.0.0.1:31337");
                assert_eq!(a.log_dir, PathBuf::from("conch-logs"));
                assert!(!a.no_upgrade);
            }
            other => panic!("wrong variant: {other:?}"),
        }

        let cli = parse(&[
            "listen",
            "--listen",
            "0.0.0.0:4444",
            "--listen",
            "0.0.0.0:5555",
            "--control",
            "127.0.0.1:40000",
            "--log-dir",
            "/tmp/logs",
            "--no-upgrade",
        ])
        .unwrap();
        match cli.command.unwrap() {
            Commands::Listen(a) => {
                assert_eq!(
                    a.listen,
                    vec!["0.0.0.0:4444".to_string(), "0.0.0.0:5555".to_string()]
                );
                assert_eq!(a.control, "127.0.0.1:40000");
                assert_eq!(a.log_dir, PathBuf::from("/tmp/logs"));
                assert!(a.no_upgrade);
            }
            other => panic!("wrong variant: {other:?}"),
        }

        match parse(&["ls"]).unwrap().command.unwrap() {
            Commands::Ls(a) => {
                assert!(!a.json);
                assert_eq!(a.client.connect, default_addr());
            }
            other => panic!("wrong variant: {other:?}"),
        }
        match parse(&["ls", "--json", "--connect", "127.0.0.1:9"])
            .unwrap()
            .command
            .unwrap()
        {
            Commands::Ls(a) => {
                assert!(a.json);
                assert_eq!(a.client.connect, "127.0.0.1:9");
            }
            other => panic!("wrong variant: {other:?}"),
        }
        match parse(&["run", "s1", "id -a", "--timeout-ms", "2500", "--json"])
            .unwrap()
            .command
            .unwrap()
        {
            Commands::Run(a) => {
                assert_eq!(a.session, "s1");
                assert_eq!(a.command, "id -a");
                assert_eq!(a.timeout_ms, Some(2500));
                assert!(a.json);
            }
            other => panic!("wrong variant: {other:?}"),
        }
        match parse(&["attach", "s1"]).unwrap().command.unwrap() {
            Commands::Attach(a) => assert_eq!(a.session, "s1"),
            other => panic!("wrong variant: {other:?}"),
        }
        match parse(&["read", "s2", "--lines", "20"])
            .unwrap()
            .command
            .unwrap()
        {
            Commands::Read(a) => {
                assert_eq!(a.session, "s2");
                assert_eq!(a.lines, Some(20));
            }
            other => panic!("wrong variant: {other:?}"),
        }
        match parse(&[
            "enum",
            "s1",
            "--checks",
            "identity,sudo",
            "--json",
            "--out",
            "/tmp/e.json",
        ])
        .unwrap()
        .command
        .unwrap()
        {
            Commands::Enum(a) => {
                assert_eq!(a.checks, vec!["identity".to_string(), "sudo".to_string()]);
                assert!(a.json);
                assert_eq!(a.out, Some(PathBuf::from("/tmp/e.json")));
            }
            other => panic!("wrong variant: {other:?}"),
        }
        match parse(&["analyze", "s1", "--out", "/tmp/a.json"])
            .unwrap()
            .command
            .unwrap()
        {
            Commands::Analyze(a) => {
                assert!(!a.json);
                assert_eq!(a.out, Some(PathBuf::from("/tmp/a.json")));
            }
            other => panic!("wrong variant: {other:?}"),
        }
        match parse(&["upload", "s1", "/tmp/l", "/tmp/r"])
            .unwrap()
            .command
            .unwrap()
        {
            Commands::Upload(a) => {
                assert_eq!(
                    (a.session.as_str(), a.local.as_str(), a.remote.as_str()),
                    ("s1", "/tmp/l", "/tmp/r")
                );
            }
            other => panic!("wrong variant: {other:?}"),
        }
        match parse(&["download", "s1", "/tmp/r", "/tmp/l"])
            .unwrap()
            .command
            .unwrap()
        {
            Commands::Download(a) => {
                assert_eq!(
                    (a.session.as_str(), a.remote.as_str(), a.local.as_str()),
                    ("s1", "/tmp/r", "/tmp/l")
                );
            }
            other => panic!("wrong variant: {other:?}"),
        }
        match parse(&["report", "s1", "--out", "/tmp/r.md"])
            .unwrap()
            .command
            .unwrap()
        {
            Commands::Report(a) => {
                assert_eq!(a.session, "s1");
                assert_eq!(a.out, Some(PathBuf::from("/tmp/r.md")));
            }
            other => panic!("wrong variant: {other:?}"),
        }
        match parse(&["kill", "s1"]).unwrap().command.unwrap() {
            Commands::Kill(a) => assert_eq!(a.session, "s1"),
            other => panic!("wrong variant: {other:?}"),
        }
        match parse(&["payloads", "--host", "10.10.14.5", "--port", "4444"])
            .unwrap()
            .command
            .unwrap()
        {
            Commands::Payloads(a) => {
                assert_eq!(a.host, "10.10.14.5");
                assert_eq!(a.port, 4444);
                assert_eq!(a.os, "all");
                assert!(a.shell.is_none());
            }
            other => panic!("wrong variant: {other:?}"),
        }
        match parse(&[
            "payloads", "--host", "h", "--port", "1", "--os", "unix", "--shell", "bash",
        ])
        .unwrap()
        .command
        .unwrap()
        {
            Commands::Payloads(a) => {
                assert_eq!(a.os, "unix");
                assert_eq!(a.shell.as_deref(), Some("bash"));
            }
            other => panic!("wrong variant: {other:?}"),
        }
        match parse(&["mcp", "--connect", "127.0.0.1:31338"])
            .unwrap()
            .command
            .unwrap()
        {
            Commands::Mcp(a) => assert_eq!(a.connect, "127.0.0.1:31338"),
            other => panic!("wrong variant: {other:?}"),
        }
        assert!(matches!(
            parse(&["version"]).unwrap().command.unwrap(),
            Commands::Version
        ));
        // `help` is clap's built-in help subcommand.
        assert!(parse(&["help"]).is_err());
    }

    #[test]
    fn update_flag_works_without_a_subcommand_and_anywhere() {
        let cli = parse(&["--update"]).unwrap();
        assert!(cli.update);
        assert!(cli.command.is_none());
        assert!(parse(&["--update", "--quiet"]).unwrap().update);
        let cli = parse(&["root", "s1", "--update"]).unwrap();
        assert!(cli.update);
        assert!(matches!(cli.command, Some(Commands::Root(_))));
        assert!(!parse(&["ls"]).unwrap().update);
    }

    #[test]
    fn root_args_support_no_attach_and_limits() {
        match parse(&["root", "s1"]).unwrap().command.unwrap() {
            Commands::Root(a) => {
                assert_eq!(a.session, "s1");
                assert!(!a.json);
                assert!(!a.no_attach);
                assert_eq!(a.max_attempts, 40);
                assert_eq!(a.timeout_ms, None);
            }
            other => panic!("wrong variant: {other:?}"),
        }
        match parse(&[
            "root",
            "s2",
            "--no-attach",
            "--json",
            "--max-attempts",
            "5",
            "--timeout-ms",
            "3000",
            "--out",
            "/tmp/r.json",
        ])
        .unwrap()
        .command
        .unwrap()
        {
            Commands::Root(a) => {
                assert!(a.no_attach);
                assert!(a.json);
                assert_eq!(a.max_attempts, 5);
                assert_eq!(a.timeout_ms, Some(3000));
                assert_eq!(a.out, Some(PathBuf::from("/tmp/r.json")));
            }
            other => panic!("wrong variant: {other:?}"),
        }
        match parse(&["upgrade", "s1", "--json"])
            .unwrap()
            .command
            .unwrap()
        {
            Commands::Upgrade(a) => {
                assert_eq!(a.session, "s1");
                assert!(a.json);
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn global_quiet_flag_parses_before_or_after_the_subcommand() {
        assert!(!parse(&["ls"]).unwrap().quiet, "quiet defaults to off");
        assert!(parse(&["--quiet", "ls"]).unwrap().quiet);
        assert!(parse(&["ls", "--quiet"]).unwrap().quiet);
        assert!(parse(&["-q", "version"]).unwrap().quiet);
        assert!(parse(&["version", "-q"]).unwrap().quiet);
    }

    #[test]
    fn usage_errors_are_reported_by_clap() {
        assert!(parse(&["nope"]).is_err());
        assert!(parse(&["run", "s1"]).is_err()); // missing COMMAND
        assert!(parse(&["payloads", "--host", "h"]).is_err()); // missing --port
        assert!(parse(&["payloads", "--host", "h", "--port", "4444", "--os", "plan9"]).is_err());
        assert!(parse(&["payloads", "--host", "h", "--port", "notaport"]).is_err());
    }

    #[tokio::test]
    async fn run_returns_expected_exit_codes_for_trivial_commands() {
        assert_eq!(run(vec![]).await, 0); // help
        assert_eq!(run(vec!["help".to_string()]).await, 0);
        assert_eq!(run(vec!["version".to_string()]).await, 0);
        assert_eq!(run(vec!["definitely-not-a-command".to_string()]).await, 2);
        assert_eq!(run(vec!["run".to_string()]).await, 2);
    }

    #[tokio::test]
    async fn payloads_command_filters_and_validates() {
        let base = |extra: Vec<&str>| -> PayloadsArgs {
            let _ = extra;
            PayloadsArgs {
                host: "10.10.14.5".into(),
                port: 4444,
                os: "unix".into(),
                shell: None,
            }
        };
        assert_eq!(cmd_payloads(base(vec![])), 0);
        let mut a = base(vec![]);
        a.shell = Some("bash".into());
        assert_eq!(cmd_payloads(a), 0);
        let mut a = base(vec![]);
        a.shell = Some("does-not-exist".into());
        assert_eq!(cmd_payloads(a), 1);
        let mut a = base(vec![]);
        a.host = "bad host;id".into();
        assert_eq!(cmd_payloads(a), 1);
        let mut a = base(vec![]);
        a.port = 0;
        assert_eq!(cmd_payloads(a), 1);
        let mut a = base(vec![]);
        a.os = "windows".into();
        a.shell = Some("powershell".into());
        assert_eq!(cmd_payloads(a), 0);
    }

    #[tokio::test]
    async fn client_commands_fail_cleanly_when_no_handler_is_running() {
        // Bind-then-drop to get a port that is almost certainly closed.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        drop(l);
        let c = |_json: bool| ClientArgs {
            connect: addr.clone(),
        };
        assert_eq!(
            cmd_ls(LsArgs {
                client: c(false),
                json: false
            })
            .await,
            1
        );
        assert_eq!(
            cmd_run(RunArgs {
                session: "s1".into(),
                command: "id".into(),
                timeout_ms: None,
                json: true,
                client: c(true)
            })
            .await,
            1
        );
        assert_eq!(
            cmd_read(ReadArgs {
                session: "s1".into(),
                lines: None,
                client: c(false)
            })
            .await,
            1
        );
        assert_eq!(
            cmd_enum(EnumArgs {
                session: "s1".into(),
                checks: vec![],
                json: false,
                out: None,
                client: c(false)
            })
            .await,
            1
        );
        assert_eq!(
            cmd_analyze(AnalyzeArgs {
                session: "s1".into(),
                json: false,
                out: None,
                client: c(false)
            })
            .await,
            1
        );
        assert_eq!(
            cmd_report(ReportArgs {
                session: "s1".into(),
                out: None,
                client: c(false)
            })
            .await,
            1
        );
        assert_eq!(
            cmd_upload(UploadArgs {
                session: "s1".into(),
                local: "/tmp/x".into(),
                remote: "/tmp/y".into(),
                client: c(false)
            })
            .await,
            1
        );
        assert_eq!(
            cmd_download(DownloadArgs {
                session: "s1".into(),
                remote: "/tmp/y".into(),
                local: "/tmp/x".into(),
                client: c(false)
            })
            .await,
            1
        );
        assert_eq!(
            cmd_kill(KillArgs {
                session: "s1".into(),
                client: c(false)
            })
            .await,
            1
        );
    }
}
