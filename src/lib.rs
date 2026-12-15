//! A TCP connect scanner. No raw sockets, so no root and no half-open tricks.

use std::collections::VecDeque;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Open,
    Closed,
    Filtered,
}

impl State {
    pub fn label(self) -> &'static str {
        match self {
            State::Open => "open",
            State::Closed => "closed",
            State::Filtered => "filtered",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub port: u16,
    pub state: State,
}

/// Parse `80`, `22,80,443`, `1-1024`, or any mix of those.
pub fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();

    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        match part.split_once('-') {
            Some((start, end)) => {
                let start: u16 = start
                    .trim()
                    .parse()
                    .map_err(|_| format!("not a port number: {start}"))?;
                let end: u16 = end
                    .trim()
                    .parse()
                    .map_err(|_| format!("not a port number: {end}"))?;
                if start == 0 || end == 0 {
                    return Err("port 0 is not scannable".to_string());
                }
                if start > end {
                    return Err(format!("range {start}-{end} runs backwards"));
                }
                ports.extend(start..=end);
            }
            None => {
                let port: u16 = part
                    .parse()
                    .map_err(|_| format!("not a port number: {part}"))?;
                if port == 0 {
                    return Err("port 0 is not scannable".to_string());
                }
                ports.push(port);
            }
        }
    }

    if ports.is_empty() {
        return Err("no ports given".to_string());
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

/// Parse `500ms`, `2s`, `1m`, or a bare number of milliseconds.
pub fn parse_duration(text: &str) -> Result<Duration, String> {
    let text = text.trim().to_ascii_lowercase();
    let (digits, scale) = if let Some(rest) = text.strip_suffix("ms") {
        (rest, 1u64)
    } else if let Some(rest) = text.strip_suffix('s') {
        (rest, 1_000)
    } else if let Some(rest) = text.strip_suffix('m') {
        (rest, 60_000)
    } else {
        (text.as_str(), 1)
    };

    let value: u64 = digits
        .trim()
        .parse()
        .map_err(|_| format!("not a duration: {text}"))?;
    if value == 0 {
        return Err("timeout must be greater than zero".to_string());
    }
    Ok(Duration::from_millis(value * scale))
}

/// One connection attempt per address the host resolves to.
pub fn probe(host: &str, port: u16, timeout: Duration) -> State {
    let Ok(addresses) = (host, port).to_socket_addrs() else {
        return State::Filtered;
    };

    let mut last = State::Filtered;
    for address in addresses {
        match connect(address, timeout) {
            State::Open => return State::Open,
            other => last = other,
        }
    }
    last
}

fn connect(address: SocketAddr, timeout: Duration) -> State {
    match TcpStream::connect_timeout(&address, timeout) {
        Ok(_) => State::Open,
        Err(error) => match error.kind() {
            std::io::ErrorKind::ConnectionRefused => State::Closed,
            _ => State::Filtered,
        },
    }
}

/// Scan `ports` against `host` using a fixed number of worker threads.
pub fn scan(host: &str, ports: &[u16], timeout: Duration, workers: usize) -> Vec<Finding> {
    let queue: Mutex<VecDeque<u16>> = Mutex::new(ports.iter().copied().collect());
    let results: Mutex<Vec<Finding>> = Mutex::new(Vec::with_capacity(ports.len()));
    let workers = workers.clamp(1, 512);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let next = {
                    let mut queue = queue.lock().expect("queue lock");
                    queue.pop_front()
                };
                let Some(port) = next else { break };
                let state = probe(host, port, timeout);
                results
                    .lock()
                    .expect("results lock")
                    .push(Finding { port, state });
            });
        }
    });

    let mut findings = results.into_inner().expect("results lock");
    findings.sort_by_key(|finding| finding.port);
    findings
}

pub fn service_name(port: u16) -> Option<&'static str> {
    const NAMES: &[(u16, &str)] = &[
        (20, "ftp-data"),
        (21, "ftp"),
        (22, "ssh"),
        (23, "telnet"),
        (25, "smtp"),
        (53, "domain"),
        (67, "dhcp"),
        (69, "tftp"),
        (80, "http"),
        (110, "pop3"),
        (111, "rpcbind"),
        (123, "ntp"),
        (135, "msrpc"),
        (139, "netbios-ssn"),
        (143, "imap"),
        (161, "snmp"),
        (389, "ldap"),
        (443, "https"),
        (445, "microsoft-ds"),
        (465, "smtps"),
        (514, "syslog"),
        (587, "submission"),
        (631, "ipp"),
        (636, "ldaps"),
        (873, "rsync"),
        (993, "imaps"),
        (995, "pop3s"),
        (1080, "socks"),
        (1433, "ms-sql"),
        (1521, "oracle"),
        (2049, "nfs"),
        (2375, "docker"),
        (3000, "node-dev"),
        (3306, "mysql"),
        (3389, "rdp"),
        (5432, "postgres"),
        (5601, "kibana"),
        (5672, "amqp"),
        (5900, "vnc"),
        (6379, "redis"),
        (8000, "http-alt"),
        (8080, "http-proxy"),
        (8443, "https-alt"),
        (8888, "sun-answerbook"),
        (9000, "cslistener"),
        (9090, "zeus-admin"),
        (9200, "elasticsearch"),
        (11211, "memcache"),
        (15672, "rabbitmq-mgmt"),
        (27017, "mongodb"),
    ];
    NAMES
        .iter()
        .find(|(known, _)| *known == port)
        .map(|(_, name)| *name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_ports() {
        assert_eq!(parse_ports("80").unwrap(), vec![80]);
    }

    #[test]
    fn parses_lists_and_ranges() {
        assert_eq!(parse_ports("22,80,443").unwrap(), vec![22, 80, 443]);
        assert_eq!(parse_ports("80-83").unwrap(), vec![80, 81, 82, 83]);
        assert_eq!(
            parse_ports("443, 22, 80-81").unwrap(),
            vec![22, 80, 81, 443]
        );
    }

    #[test]
    fn removes_duplicates() {
        assert_eq!(parse_ports("80,80,79-81").unwrap(), vec![79, 80, 81]);
    }

    #[test]
    fn rejects_bad_specs() {
        assert!(parse_ports("").is_err());
        assert!(parse_ports("http").is_err());
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("100-50").is_err());
        assert!(parse_ports("70000").is_err());
    }

    #[test]
    fn parses_durations() {
        assert_eq!(parse_duration("300ms").unwrap(), Duration::from_millis(300));
        assert_eq!(parse_duration("2s").unwrap(), Duration::from_secs(2));
        assert_eq!(parse_duration("1m").unwrap(), Duration::from_secs(60));
        assert_eq!(parse_duration("250").unwrap(), Duration::from_millis(250));
        assert!(parse_duration("0").is_err());
        assert!(parse_duration("soon").is_err());
    }

    #[test]
    fn open_port_is_found() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        assert_eq!(
            probe("127.0.0.1", port, Duration::from_millis(500)),
            State::Open
        );
    }

    #[test]
    fn closed_port_is_reported_closed() {
        // Bind then drop, so the port is almost certainly free and refusing.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        assert_eq!(
            probe("127.0.0.1", port, Duration::from_millis(500)),
            State::Closed
        );
    }

    #[test]
    fn scan_returns_one_finding_per_port() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let findings = scan("127.0.0.1", &[port, port], Duration::from_millis(500), 4);
        assert_eq!(findings.len(), 2, "scan reports what it was given");
        assert!(findings.iter().all(|finding| finding.state == State::Open));
    }

    #[test]
    fn workers_do_not_drop_results() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let ports: Vec<u16> = (0..32)
            .map(|offset| port.wrapping_add(offset).max(1))
            .collect();
        let findings = scan("127.0.0.1", &ports, Duration::from_millis(200), 8);
        assert_eq!(findings.len(), ports.len());
    }

    #[test]
    fn names_common_services() {
        assert_eq!(service_name(22), Some("ssh"));
        assert_eq!(service_name(443), Some("https"));
        assert_eq!(service_name(3306), Some("mysql"));
        assert_eq!(service_name(65535), None);
    }

    #[test]
    fn unresolvable_host_is_filtered_not_a_panic() {
        assert_eq!(
            probe("host.invalid.example", 80, Duration::from_millis(100)),
            State::Filtered
        );
    }
}
