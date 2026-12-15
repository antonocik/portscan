use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_portscan"))
}

fn run(args: &[&str]) -> (String, String, i32) {
    let output = Command::new(binary()).args(args).output().expect("runs");
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        output.status.code().unwrap_or(-1),
    )
}

/// A port that something is really listening on, held open for the test.
fn open_port() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    (listener, port)
}

#[test]
fn finds_a_real_listening_port() {
    let (_listener, port) = open_port();
    let (stdout, _, code) = run(&["127.0.0.1", "--ports", &port.to_string()]);
    assert_eq!(code, 0);
    assert!(stdout.contains("1 open"), "got: {stdout}");
    assert!(stdout.contains(&port.to_string()), "got: {stdout}");
}

#[test]
fn reports_nothing_for_a_closed_port() {
    let (listener, port) = open_port();
    drop(listener);
    let (stdout, _, code) = run(&[
        "127.0.0.1",
        "--ports",
        &port.to_string(),
        "--timeout",
        "300ms",
    ]);
    assert_eq!(code, 0);
    assert!(stdout.contains("0 open"), "got: {stdout}");
    assert!(stdout.contains("no open ports"), "got: {stdout}");
}

#[test]
fn all_flag_shows_closed_ports() {
    let (listener, port) = open_port();
    drop(listener);
    let (stdout, _, code) = run(&[
        "127.0.0.1",
        "--ports",
        &port.to_string(),
        "--all",
        "--timeout",
        "300ms",
    ]);
    assert_eq!(code, 0);
    assert!(stdout.contains("closed"), "got: {stdout}");
}

#[test]
fn json_output_is_shaped_for_scripts() {
    let (_listener, port) = open_port();
    let (stdout, _, code) = run(&["127.0.0.1", "--ports", &format!("{port},{port}"), "--json"]);
    assert_eq!(code, 0);
    assert!(stdout.trim().starts_with('{'), "got: {stdout}");
    assert!(stdout.contains("\"counts\":{\"open\":1"), "got: {stdout}");
    assert!(stdout.contains(&format!("\"port\":{port},\"state\":\"open\"")));
}

#[test]
fn names_the_service_it_recognises() {
    let (stdout, _, _) = run(&["127.0.0.1", "--ports", "22", "--all", "--timeout", "200ms"]);
    assert!(stdout.contains("ssh"), "got: {stdout}");
}

#[test]
fn rejects_a_bad_port_spec() {
    let (_, stderr, code) = run(&["127.0.0.1", "--ports", "http"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("not a port number"), "got: {stderr}");
}

#[test]
fn rejects_a_bad_timeout() {
    let (_, stderr, code) = run(&["127.0.0.1", "--ports", "80", "--timeout", "soon"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("not a duration"), "got: {stderr}");
}

#[test]
fn missing_host_is_reported() {
    let (_, stderr, code) = run(&["--ports", "80"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("no host given"), "got: {stderr}");
}

#[test]
fn help_mentions_the_permission_warning() {
    let (stdout, _, code) = run(&["--help"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("permission"), "got: {stdout}");
}
