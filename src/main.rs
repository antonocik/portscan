use std::io::Write;
use std::process::ExitCode;

use portscan::{parse_duration, parse_ports, scan, service_name, State};

const USAGE: &str = "\
portscan - TCP connect scanner

USAGE:
    portscan <host> [options]

OPTIONS:
    --ports SPEC     80, 22,80,443, 1-1024, or a mix (default 1-1024)
    --timeout DUR    500ms, 2s, 1m, or a bare number of ms (default 500ms)
    --concurrency N  worker threads (default 64, max 512)
    --all            also print closed and filtered ports
    --json           machine readable output

Only scan hosts you own or have written permission to test. This is a connect
scan: it completes a TCP handshake, so it shows up in the target's logs.

EXAMPLES:
    portscan 127.0.0.1 --ports 1-1024
    portscan example.com --ports 22,80,443 --json
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|arg| arg == "-h" || arg == "--help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    let mut host: Option<String> = None;
    let mut spec = "1-1024".to_string();
    let mut timeout_text = "500ms".to_string();
    let mut concurrency = 64usize;
    let mut show_all = false;
    let mut json = false;

    let mut index = 0;
    while index < args.len() {
        let value = |at: usize, flag: &str| -> Result<String, String> {
            args.get(at + 1)
                .cloned()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match args[index].as_str() {
            "--ports" => match value(index, "--ports") {
                Ok(text) => {
                    spec = text;
                    index += 2;
                }
                Err(message) => return fail(&message),
            },
            "--timeout" => match value(index, "--timeout") {
                Ok(text) => {
                    timeout_text = text;
                    index += 2;
                }
                Err(message) => return fail(&message),
            },
            "--concurrency" => match value(index, "--concurrency").and_then(|raw| {
                raw.parse()
                    .map_err(|_| "--concurrency needs a number".to_string())
            }) {
                Ok(count) => {
                    concurrency = count;
                    index += 2;
                }
                Err(message) => return fail(&message),
            },
            "--all" => {
                show_all = true;
                index += 1;
            }
            "--json" => {
                json = true;
                index += 1;
            }
            flag if flag.starts_with("--") => return fail(&format!("unknown option {flag}")),
            target => {
                host = Some(target.to_string());
                index += 1;
            }
        }
    }

    let Some(host) = host else {
        return fail("no host given");
    };

    let ports = match parse_ports(&spec) {
        Ok(ports) => ports,
        Err(message) => return fail(&message),
    };
    let timeout = match parse_duration(&timeout_text) {
        Ok(timeout) => timeout,
        Err(message) => return fail(&message),
    };

    let findings = scan(&host, &ports, timeout, concurrency);
    let open: Vec<_> = findings.iter().filter(|f| f.state == State::Open).collect();
    let closed = findings.iter().filter(|f| f.state == State::Closed).count();
    let filtered = findings
        .iter()
        .filter(|f| f.state == State::Filtered)
        .count();

    if json {
        print_json(&host, &findings, open.len(), closed, filtered);
        return ExitCode::SUCCESS;
    }

    emit(&format!(
        "{host}: {} port(s) scanned, {} open, {} closed, {} filtered",
        findings.len(),
        open.len(),
        closed,
        filtered
    ));
    emit("");

    if show_all {
        emit(&format!("{:<7} {:<9} SERVICE", "PORT", "STATE"));
        for finding in &findings {
            emit(&format!(
                "{:<7} {:<9} {}",
                finding.port,
                finding.state.label(),
                service_name(finding.port).unwrap_or("-")
            ));
        }
    } else if open.is_empty() {
        emit("no open ports");
    } else {
        emit(&format!("{:<7} SERVICE", "PORT"));
        for finding in open {
            emit(&format!(
                "{:<7} {}",
                finding.port,
                service_name(finding.port).unwrap_or("-")
            ));
        }
    }

    ExitCode::SUCCESS
}

fn print_json(
    host: &str,
    findings: &[portscan::Finding],
    open: usize,
    closed: usize,
    filtered: usize,
) {
    let rows: Vec<String> = findings
        .iter()
        .map(|finding| {
            format!(
                "{{\"port\":{},\"state\":\"{}\",\"service\":{}}}",
                finding.port,
                finding.state.label(),
                match service_name(finding.port) {
                    Some(name) => format!("\"{name}\""),
                    None => "null".to_string(),
                }
            )
        })
        .collect();

    emit(&format!(
        "{{\"host\":\"{}\",\"counts\":{{\"open\":{open},\"closed\":{closed},\"filtered\":{filtered}}},\"ports\":[{}]}}",
        escape(host),
        rows.join(",")
    ));
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            control if (control as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => out.push(other),
        }
    }
    out
}

fn fail(message: &str) -> ExitCode {
    eprintln!("portscan: {message}");
    eprintln!("try: portscan --help");
    ExitCode::FAILURE
}

fn emit(text: &str) {
    let mut stdout = std::io::stdout().lock();
    if let Err(error) = writeln!(stdout, "{text}") {
        if error.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
    }
}
