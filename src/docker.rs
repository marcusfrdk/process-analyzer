use std::io::{ErrorKind, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};
use serde::{Deserialize, Serialize};

/// Always the local one. Settings could lead to another computer.
const SOCKET: &str = "/var/run/docker.sock";
const LIMIT: Duration = Duration::from_secs(5);
const LONGEST_ANSWER: u64 = 4 << 20;

const UNCLEAR: &str = "Docker's answer was not understood.";

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Container {
    pub id: String,
    pub name: String,
    pub image: String,
}

/// The answer also has environment variables, which can contain passwords.
/// Whatever is not listed here is dropped.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Answer {
    id: String,
    name: String,
    state: State,
    config: Config,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct State {
    pid: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Config {
    image: String,
}

fn socket_path() -> PathBuf {
    let fake = || std::env::var_os("PROCESS_ANALYZER_TEST_DOCKER");
    let fake = cfg!(debug_assertions).then(fake).flatten();
    fake.map_or(SOCKET.into(), PathBuf::from)
}

/// What Docker allows, so nothing else can be a container. This keeps the rest
/// out of the request.
fn is_possible(name: &str) -> bool {
    let is_plain = |c: char| c.is_ascii_alphanumeric();
    name.starts_with(is_plain) && name.chars().all(|c| is_plain(c) || "_.-".contains(c))
}

/// The container and its main process.
pub fn find(name: &str) -> Result<(Container, u32), String> {
    if !is_possible(name) {
        return Err(format!("No container is called {name}."));
    }
    let answer = ask(&socket_path(), name).map_err(|error| match error.kind() {
        ErrorKind::PermissionDenied => "Docker requires root. Use sudo.".into(),
        ErrorKind::NotFound | ErrorKind::ConnectionRefused => "Docker is not running.".into(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut => "Docker does not answer.".into(),
        _ => format!("Docker cannot be asked: {error}"),
    })?;
    understand(name, &answer)
}

fn ask(path: &Path, name: &str) -> std::io::Result<Vec<u8>> {
    let deadline = Instant::now() + LIMIT;
    // Connecting would wait without a limit if the queue is full.
    let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
    let socket: OwnedFd = socket_with(AddressFamily::UNIX, SocketType::STREAM, flags, None)?;
    connect(&socket, &SocketAddrUnix::new(path)?)?;
    let mut stream = UnixStream::from(socket);
    stream.set_nonblocking(false)?;
    stream.set_write_timeout(Some(LIMIT))?;
    // In this version, the answer ends with the connection.
    write!(stream, "GET /containers/{name}/json HTTP/1.0\r\n\r\n")?;

    let mut answer = Vec::new();
    let mut part = [0; 16 * 1024];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Errno::TIMEDOUT.into());
        }
        stream.set_read_timeout(Some(left))?;
        match stream.read(&mut part)? {
            0 => return Ok(answer),
            length => answer.extend_from_slice(&part[..length]),
        }
        if answer.len() as u64 > LONGEST_ANSWER {
            return Ok(Vec::new());
        }
    }
}

fn understand(name: &str, answer: &[u8]) -> Result<(Container, u32), String> {
    let end = answer.windows(4).position(|part| part == b"\r\n\r\n");
    let (head, body) = answer.split_at(end.ok_or(UNCLEAR)?);
    let head = std::str::from_utf8(head).map_err(|_| UNCLEAR)?;
    match head.split_whitespace().nth(1) {
        Some("200") => {}
        Some("400") => return Err(format!("Several containers start with {name}.")),
        Some("404") => return Err(format!("No container is called {name}.")),
        _ => return Err(UNCLEAR.into()),
    }
    let answer: Answer = serde_json::from_slice(body).map_err(|_| UNCLEAR)?;
    if answer.id.len() != 64 || !answer.id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(UNCLEAR.into());
    }
    let name = answer.name.trim_start_matches('/').to_string();
    if answer.state.pid == 0 {
        return Err(not_running(&name));
    }
    let container = Container {
        id: answer.id,
        name,
        image: answer.config.image,
    };
    Ok((container, answer.state.pid))
}

pub fn not_running(name: &str) -> String {
    format!("{name} is not running.")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(status: &str, body: &str) -> Vec<u8> {
        format!("HTTP/1.0 {status}\r\nContent-Type: application/json\r\n\r\n{body}").into_bytes()
    }

    fn body(pid: u32) -> String {
        let id = "ab".repeat(32);
        format!(
            r#"{{"Id":"{id}","Name":"/shop-db","State":{{"Pid":{pid},"Status":"running"}},
                "Config":{{"Image":"postgres:17","Env":["PASSWORD=secret"]}},"Image":"sha256:0"}}"#
        )
    }

    #[test]
    fn only_possible_names_are_asked_for() {
        for name in ["shop-db", "3f", "a_b.c-1", "0"] {
            assert!(is_possible(name), "{name}");
        }
        for name in [
            "",
            "-a",
            ".",
            "..",
            "../info",
            "a/b",
            "/a",
            "a b",
            "a\r\nX: y",
            "a?b",
            "a%2f",
            "ä",
        ] {
            assert!(!is_possible(name), "{name}");
            assert_eq!(find(name), Err(format!("No container is called {name}.")));
        }
    }

    #[test]
    fn only_four_fields_are_kept() {
        let (container, pid) = understand("shop", &answer("200 OK", &body(42))).unwrap();
        assert_eq!(pid, 42);
        let expected = Container {
            id: "ab".repeat(32),
            name: "shop-db".into(),
            image: "postgres:17".into(),
        };
        assert_eq!(container, expected);
        let stored = serde_json::to_string(&container).unwrap();
        assert!(!stored.contains("secret"));
    }

    #[test]
    fn every_other_answer_has_its_message() {
        let understood = |answer: &[u8]| understand("ab", answer).unwrap_err();
        assert_eq!(
            understood(&answer("404 Not Found", "{}")),
            "No container is called ab."
        );
        assert_eq!(
            understood(&answer("400 Bad Request", "{}")),
            "Several containers start with ab."
        );
        assert_eq!(
            understood(&answer("200 OK", &body(0))),
            "shop-db is not running."
        );
        let short_id = body(42).replace(&"ab".repeat(32), "abab");
        let cut = body(42)[..60].to_string();
        for broken in [
            answer("200 OK", "[]"),
            answer("200 OK", &short_id),
            answer("200 OK", &cut),
            answer("500 Internal Server Error", &body(42)),
            answer("", &body(42)),
            b"HTTP/1.0 200 OK".to_vec(),
            b"\xff\r\n\r\n{}".to_vec(),
            Vec::new(),
        ] {
            assert_eq!(understood(&broken), UNCLEAR);
        }
    }
}
