use std::ffi::OsStr;
use std::io::{Error, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustix::cmsg_space;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketFlags, SocketType, recv, recvmsg, send, sendmsg,
    socketpair,
};
use rustix::thread::{CapabilitySet, CapabilitySets, set_capabilities, set_no_new_privs};
use serde::{Deserialize, Serialize};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};

use crate::gpu;
use crate::record::{
    Closing, Ending, FAILED, OK, Options, Signals, Start, Taken, USAGE, Writer, stopped_too_early,
};
use crate::report::say;
use crate::trace::SystemCalls;

pub const SHUTDOWN_LIMIT: Duration = Duration::from_secs(30);
const READY_LIMIT: Duration = Duration::from_secs(10);
const KILL_LIMIT: Duration = Duration::from_secs(1);
const STEP: Duration = Duration::from_millis(10);

const COPY: &str = "pa-as-user";
const READY: &[u8] = b"ready";
const LARGEST_MESSAGE: usize = 256 * 1024;
/// A sample of very many processes must still fit into the socket's buffer.
const MOST_FOR_NAMES: usize = 32 * 1024;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct User {
    uid: u32,
    gid: u32,
}

pub enum Role {
    Ordinary,
    Root(User),
    Copy(User),
    GpuReader,
}

/// Lets a test use both processes without being root.
fn is_rehearsal() -> bool {
    cfg!(debug_assertions)
        && !rustix::process::getuid().is_root()
        && std::env::var_os("PROCESS_ANALYZER_TEST_SPLIT").is_some()
}

pub fn role(program: Option<&OsStr>) -> Result<Role, (u8, String)> {
    let user = User::from_sudo(|name| std::env::var(name).ok());
    if program.is_some_and(|program| program == COPY) {
        let user = user.ok_or((FAILED, "SUDO_UID and SUDO_GID are missing.".into()))?;
        let keeps_groups = is_rehearsal();
        user.settle(keeps_groups).map_err(|line| (FAILED, line))?;
        return Ok(Role::Copy(user));
    }
    let real = rustix::process::getuid().is_root();
    let effective = rustix::process::geteuid().is_root();
    if program.is_some_and(|program| program == gpu::READER) && !real {
        let user = User {
            uid: rustix::process::getuid().as_raw(),
            gid: rustix::process::getgid().as_raw(),
        };
        // An ordinary user's groups can be what gives access to the card.
        user.settle(true).map_err(|line| (FAILED, line))?;
        return Ok(Role::GpuReader);
    }
    match (real, effective, user) {
        (true, true, Some(user)) => Ok(Role::Root(user)),
        (false, false, Some(user)) if is_rehearsal() => Ok(Role::Root(user)),
        (false, false, _) => Ok(Role::Ordinary),
        _ => Err((USAGE, "root must use sudo from an ordinary account.".into())),
    }
}

impl User {
    fn from_sudo(variable: impl Fn(&str) -> Option<String>) -> Option<User> {
        let id = |name| {
            let text = variable(name)?;
            let is_number = text.bytes().all(|byte| byte.is_ascii_digit());
            let id = text.parse().ok().filter(|_| is_number)?;
            (1..u32::MAX).contains(&id).then_some(id)
        };
        Some(User {
            uid: id("SUDO_UID")?,
            gid: id("SUDO_GID")?,
        })
    }

    /// A test must not find the real home of whoever runs it.
    pub fn account(&self) -> Option<u32> {
        (!is_rehearsal()).then_some(self.uid)
    }

    /// The same program with the same arguments. The standard library also
    /// clears the supplementary groups.
    fn copy(&self) -> Command {
        let mut program = "/proc/self/exe".into();
        if cfg!(debug_assertions)
            && let Some(fake) = std::env::var_os("PROCESS_ANALYZER_TEST_WRITER")
        {
            program = fake;
        }
        let mut command = Command::new(program);
        command.arg0(COPY).args(std::env::args_os().skip(1));
        if !is_rehearsal() {
            command.uid(self.uid).gid(self.gid);
        }
        command
    }

    /// Continues as this user. Returns only if that fails.
    pub fn take_over(&self) -> Error {
        self.copy().exec()
    }

    fn settle(&self, keeps_groups: bool) -> Result<(), String> {
        // Leaving root does not clear the inheritable set.
        let none = CapabilitySets {
            effective: CapabilitySet::empty(),
            permitted: CapabilitySet::empty(),
            inheritable: CapabilitySet::empty(),
        };
        set_capabilities(None, none)
            .and_then(|()| set_no_new_privs(true))
            .map_err(|error| format!("cannot give up privileges: {error}"))?;
        let status = std::fs::read_to_string("/proc/self/status")
            .map_err(|error| format!("cannot read /proc/self/status: {error}"))?;
        match self.wrong_field(&status) {
            Some("Groups") if keeps_groups => Ok(()),
            Some(field) => Err(format!(
                "privileges were not given up completely: {field} is wrong."
            )),
            None => Ok(()),
        }
    }

    fn wrong_field(&self, status: &str) -> Option<&'static str> {
        let (uid, gid) = (self.uid.to_string(), self.gid.to_string());
        let no_capability = ["0000000000000000"];
        let expected: [(&str, &[&str]); 8] = [
            ("Uid", &[uid.as_str(); 4]),
            ("Gid", &[gid.as_str(); 4]),
            ("CapInh", &no_capability),
            ("CapPrm", &no_capability),
            ("CapEff", &no_capability),
            ("CapAmb", &no_capability),
            ("NoNewPrivs", &["1"]),
            ("Groups", &[]),
        ];
        let is_right = |(name, values): &(&str, &[&str])| {
            let mut lines = status.lines();
            let found = lines.find_map(|line| line.strip_prefix(name)?.strip_prefix(':'));
            found.is_some_and(|found| found.split_whitespace().eq(values.iter().copied()))
        };
        let mut fields = expected.iter();
        fields.find(|field| !is_right(field)).map(|(name, _)| *name)
    }
}

#[derive(Serialize, Deserialize)]
enum Message {
    Start(Box<Start>),
    Sample(Box<Taken>),
    /// Not part of a sample, which can already fill a message.
    Calls(SystemCalls),
    End(Box<Closing>),
    Cancel(u8),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Broken {
    Forced,
    Late,
    Gone,
    Misbehaved,
}

pub struct Connection {
    writer: Child,
    socket: OwnedFd,
    dropped: u64,
    has_begun: bool,
}

impl Connection {
    /// An error is the exit status. What went wrong has been said.
    pub fn open(
        user: &User,
        start: Start,
        stacks: Option<OwnedFd>,
        signals: &Signals,
    ) -> Result<Connection, u8> {
        let started = pair().and_then(|(ours, theirs)| {
            let writer = user.copy().stdin(theirs).spawn()?;
            Ok((ours, writer))
        });
        let (socket, writer) = started.map_err(|error| {
            say(&format!("cannot start the report writer: {error}"));
            FAILED
        })?;
        let connection = Connection {
            writer,
            socket,
            dropped: 0,
            has_begun: false,
        };
        let deadline = Instant::now() + READY_LIMIT;
        let start = Message::Start(Box::new(start));
        let ready = connection
            .begin(&start, stacks)
            .map_err(Ending::Broken)
            .and_then(|()| connection.wait_until_ready(deadline, signals));
        match ready {
            Ok(()) => Ok(connection),
            Err(Ending::NotBegun(status, line)) => {
                say(&line);
                Err(connection.cancel(status, Instant::now() + SHUTDOWN_LIMIT, signals))
            }
            Err(Ending::Broken(broken)) => Err(connection.abort(broken)),
            Err(Ending::Stop(_)) => Err(FAILED),
        }
    }

    fn wait_until_ready(&self, deadline: Instant, signals: &Signals) -> Result<(), Ending> {
        loop {
            if signals.stop().is_some() {
                return Err(stopped_too_early());
            }
            match self.hear().map_err(Ending::Broken)? {
                Some(message) if message == READY => return Ok(()),
                Some(_) => return Err(Ending::Broken(Broken::Misbehaved)),
                None if Instant::now() >= deadline => return Err(Ending::Broken(Broken::Late)),
                None => std::thread::sleep(STEP),
            }
        }
    }

    pub fn socket(&self) -> &OwnedFd {
        &self.socket
    }

    /// Returns None if the queue is empty.
    fn hear(&self) -> Result<Option<Vec<u8>>, Broken> {
        let mut message = vec![0; READY.len() + 1];
        match recv(&self.socket, message.as_mut_slice(), RecvFlags::DONTWAIT) {
            Err(Errno::AGAIN | Errno::INTR) => Ok(None),
            Ok((1.., length)) => {
                message.truncate(length);
                Ok(Some(message))
            }
            Ok(_) | Err(_) => Err(Broken::Gone),
        }
    }

    pub fn expect_silence(&self) -> Result<(), Broken> {
        match self.hear()? {
            None => Ok(()),
            Some(_) => Err(Broken::Misbehaved),
        }
    }

    /// The first message, which can hand over a pipe.
    fn begin(&self, start: &Message, stacks: Option<OwnedFd>) -> Result<(), Broken> {
        let start = serde_json::to_vec(start).map_err(|_| Broken::Gone)?;
        let stacks: Vec<_> = stacks.iter().map(AsFd::as_fd).collect();
        let mut space = [MaybeUninit::uninit(); cmsg_space!(ScmRights(1))];
        let mut passed = SendAncillaryBuffer::new(&mut space);
        if !stacks.is_empty() {
            passed.push(SendAncillaryMessage::ScmRights(&stacks));
        }
        let start = [IoSlice::new(&start)];
        let sent = sendmsg(&self.socket, &start, &mut passed, SendFlags::NOSIGNAL);
        sent.map(|_| ()).map_err(|_| Broken::Gone)
    }

    /// Returns false if the queue is full.
    fn send(&self, message: &Message) -> Result<bool, Broken> {
        let message = serde_json::to_vec(message).map_err(|_| Broken::Gone)?;
        let flags = SendFlags::DONTWAIT | SendFlags::NOSIGNAL;
        loop {
            return match send(&self.socket, &message, flags) {
                Ok(_) => Ok(true),
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN | Errno::NOBUFS) => Ok(false),
                Err(_) => Err(Broken::Gone),
            };
        }
    }

    pub fn take(&mut self, mut taken: Taken) -> Result<(), Broken> {
        self.has_begun = true;
        let parts = &mut taken.group.parts;
        let names = parts.iter().filter_map(|part| part.name.as_ref());
        // A control character becomes six bytes.
        let size = names.flat_map(|name| name.bytes()).map(|byte| match byte {
            0..32 => 6,
            b'"' | b'\\' => 2,
            _ => 1,
        });
        if size.sum::<usize>() > MOST_FOR_NAMES {
            for part in parts {
                part.name = None;
            }
        }
        if !self.send(&Message::Sample(Box::new(taken)))? {
            self.dropped += 1;
        }
        Ok(())
    }

    /// If there is no room, the next one says the same and more.
    pub fn tell(&mut self, calls: SystemCalls) -> Result<(), Broken> {
        self.send(&Message::Calls(calls)).map(drop)
    }

    fn deliver(
        &self,
        message: &Message,
        deadline: Instant,
        signals: &Signals,
    ) -> Result<(), Broken> {
        while !self.send(message)? {
            self.expect_silence()?;
            pause(deadline, signals)?;
        }
        Ok(())
    }

    pub fn close(mut self, mut closing: Closing, deadline: Instant, signals: &Signals) -> u8 {
        closing.dropped = self.dropped;
        match self.end(&Message::End(Box::new(closing)), deadline, signals) {
            Ok(ended) if ended.success() => OK,
            Ok(_) => self.abort(Broken::Gone),
            Err(broken) => self.abort(broken),
        }
    }

    /// The reason has been said already.
    pub fn cancel(mut self, status: u8, deadline: Instant, signals: &Signals) -> u8 {
        match self.end(&Message::Cancel(status), deadline, signals) {
            Ok(ended) if ended.code() == Some(status.into()) => status,
            _ => {
                self.kill();
                FAILED
            }
        }
    }

    fn end(
        &mut self,
        message: &Message,
        deadline: Instant,
        signals: &Signals,
    ) -> Result<ExitStatus, Broken> {
        // The writer must not begin another save after a second Ctrl+C.
        if signals.forced() {
            return Err(Broken::Forced);
        }
        self.deliver(message, deadline, signals)?;
        self.wait_for_exit(deadline, signals)
    }

    fn kill(&mut self) {
        let _ = self.writer.kill();
        self.wait_briefly();
    }

    fn wait_for_exit(
        &mut self,
        deadline: Instant,
        signals: &Signals,
    ) -> Result<ExitStatus, Broken> {
        loop {
            if let Ok(Some(status)) = self.writer.try_wait() {
                return Ok(status);
            }
            if self.expect_silence() == Err(Broken::Misbehaved) {
                return Err(Broken::Misbehaved);
            }
            pause(deadline, signals)?;
        }
    }

    fn wait_briefly(&mut self) -> Option<ExitStatus> {
        let deadline = Instant::now() + KILL_LIMIT;
        loop {
            match self.writer.try_wait() {
                Ok(None) if Instant::now() < deadline => std::thread::sleep(STEP),
                answer => return answer.ok().flatten(),
            }
        }
    }

    pub fn abort(mut self, broken: Broken) -> u8 {
        if broken == Broken::Gone {
            let status = self.wait_briefly().and_then(|status| status.code());
            // It has said why.
            if let Some(status @ (1 | 3)) = status {
                return status as u8;
            }
        }
        self.kill();
        match (broken, self.has_begun) {
            (Broken::Forced, _) => {}
            (Broken::Late, true) => say("the report was not finished in time. Try: pa report last"),
            (_, true) => say("the report writer ended unexpectedly. Try: pa report last"),
            (Broken::Late, false) => say("the report writer did not start in time."),
            (_, false) => say("the report writer could not start."),
        }
        FAILED
    }
}

fn pause(deadline: Instant, signals: &Signals) -> Result<(), Broken> {
    if signals.forced() {
        return Err(Broken::Forced);
    }
    if Instant::now() >= deadline {
        return Err(Broken::Late);
    }
    std::thread::sleep(STEP);
    Ok(())
}

pub fn pair() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let (family, kind) = (AddressFamily::UNIX, SocketType::SEQPACKET);
    Ok(socketpair(family, kind, SocketFlags::CLOEXEC, None)?)
}

pub fn events(socket: &OwnedFd, wanted: PollFlags, wait: Option<Duration>) -> PollFlags {
    let mut fds = [PollFd::new(socket, wanted)];
    let wait = wait.and_then(|wait| Timespec::try_from(wait).ok());
    match poll(&mut fds, wait.as_ref()) {
        Ok(_) => fds[0].revents(),
        Err(_) => PollFlags::empty(),
    }
}

/// Whether something can be read from each of them, or its other end is gone.
pub fn events_of<const N: usize>(from: [Option<&OwnedFd>; N], wait: Option<Duration>) -> [bool; N] {
    let known = from.iter().flatten();
    let mut fds: Vec<_> = known.map(|fd| PollFd::new(*fd, PollFlags::IN)).collect();
    let wait = wait.and_then(|wait| Timespec::try_from(wait).ok());
    let is_done = poll(&mut fds, wait.as_ref()).is_ok();
    let mut fds = fds.iter();
    from.map(|fd| {
        let fd = fd.and_then(|_| fds.next());
        is_done && fd.is_some_and(|fd| !fd.revents().is_empty())
    })
}

pub fn is_open(socket: &OwnedFd) -> bool {
    let closed = PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL;
    !events(socket, PollFlags::empty(), Some(Duration::ZERO)).intersects(closed)
}

fn extra_descriptor() -> Result<Option<u32>, String> {
    let folder = "/proc/self/fd";
    let explain = |error| format!("cannot read {folder}: {error}");
    let listed: Vec<u32> = std::fs::read_dir(folder)
        .map_err(explain)?
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    // The one that was used for listing is closed by now.
    let is_open = |fd: &u32| std::fs::read_link(format!("{folder}/{fd}")).is_ok();
    Ok(listed.into_iter().find(|fd| *fd > 2 && is_open(fd)))
}

/// A terminal sends them to every process of the recording, but only one
/// decides when it ends.
pub fn ignore_stop_signals() -> std::io::Result<()> {
    for signal in [SIGINT, SIGTERM, SIGHUP] {
        signal_hook::flag::register(signal, Arc::default())?;
    }
    Ok(())
}

pub fn write(options: Options) -> u8 {
    let refuse = |line: String| {
        say(&line);
        FAILED
    };
    match extra_descriptor() {
        Ok(None) => {}
        Ok(Some(fd)) => return refuse(format!("the report writer inherited descriptor {fd}.")),
        Err(error) => return refuse(error),
    }
    if let Err(error) = ignore_stop_signals() {
        return refuse(format!("cannot ignore signals: {error}"));
    }
    match std::io::stdin().as_fd().try_clone_to_owned() {
        Ok(socket) => serve(&socket, options),
        Err(error) => refuse(format!("cannot use the connection: {error}")),
    }
}

/// The first message can hand over a pipe.
fn receive(socket: &OwnedFd, buffer: &mut [u8]) -> Option<(Message, Option<OwnedFd>)> {
    let mut space = [MaybeUninit::uninit(); cmsg_space!(ScmRights(1))];
    let mut passed = RecvAncillaryBuffer::new(&mut space);
    let flags = RecvFlags::CMSG_CLOEXEC;
    let received = loop {
        match recvmsg(socket, &mut [IoSliceMut::new(buffer)], &mut passed, flags) {
            Err(Errno::INTR) => {}
            received => break received.ok()?,
        }
    };
    let pipe = passed.drain().find_map(|message| match message {
        RecvAncillaryMessage::ScmRights(mut pipes) => pipes.next(),
        _ => None,
    });
    Some((
        serde_json::from_slice(&buffer[..received.bytes]).ok()?,
        pipe,
    ))
}

fn serve(socket: &OwnedFd, options: Options) -> u8 {
    let mut buffer = vec![0; LARGEST_MESSAGE];
    let Some((Message::Start(start), stacks)) = receive(socket, &mut buffer) else {
        return FAILED;
    };
    let connection = socket.try_clone().map_err(|error| error.to_string());
    let writer = connection.and_then(|socket| Writer::new(options, *start, Some(socket), stacks));
    let mut writer = match writer {
        Ok(writer) => writer,
        Err(line) => {
            say(&line);
            return FAILED;
        }
    };
    if send(socket, READY, SendFlags::NOSIGNAL).is_err() {
        return FAILED;
    }
    loop {
        if !writer.wait_for_message(socket, Some(Duration::ZERO)) {
            let wait = writer.show();
            if !writer.wait_for_message(socket, wait) {
                continue;
            }
        }
        let message = receive(socket, &mut buffer).map(|(message, _)| message);
        match message {
            Some(Message::Sample(taken)) => {
                if let Err(line) = writer.take(*taken) {
                    writer.say(&line);
                    return FAILED;
                }
            }
            Some(Message::Calls(calls)) => writer.note_calls(Some(calls)),
            Some(Message::End(closing)) => return writer.finish(Some(*closing)),
            Some(Message::Cancel(status)) => return status,
            Some(Message::Start(_)) | None => return writer.finish(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::tests::Fake;
    use crate::record::tests::{no_signals, options, start, two_interrupts};
    use crate::report::{Report, StopReason};
    use crate::timeline::{Group, Loss};
    use std::path::Path;

    const STATUS: &str = "Name:\tpa\nUid:\t1000\t1000\t1000\t1000\n\
        Gid:\t1001\t1001\t1001\t1001\nGroups:\t \nCapInh:\t0000000000000000\n\
        CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n\
        CapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\n";
    const USER: User = User {
        uid: 1000,
        gid: 1001,
    };

    #[test]
    fn every_privilege_is_checked() {
        assert_eq!(USER.wrong_field(STATUS), None);
        for (field, right, wrong) in [
            ("Uid", "1000\t1000\t1000\t1000", "1000\t1000\t0\t1000"),
            ("Uid", "1000\t1000\t1000\t1000", "1000\t1000\t1000\t0"),
            ("Uid", "1000\t1000\t1000\t1000", "1000\t1000\t1000"),
            ("Gid", "1001\t1001\t1001\t1001", "0\t1001\t1001\t1001"),
            ("Groups", " ", "27 "),
            ("CapInh", "0000000000000000", "0000000800000000"),
            ("CapPrm", "0000000000000000", "0000000000000001"),
            ("CapEff", "0000000000000000", "0000000000000001"),
            ("CapAmb", "0000000000000000", "0000000000000001"),
            ("NoNewPrivs", "1", "0"),
        ] {
            let line = format!("{field}:\t{right}\n");
            assert_eq!(STATUS.matches(&line).count(), 1, "{line}");
            let changed = STATUS.replace(&line, &format!("{field}:\t{wrong}\n"));
            assert_eq!(USER.wrong_field(&changed), Some(field));
            let absent = STATUS.replace(&line, "");
            assert_eq!(USER.wrong_field(&absent), Some(field));
        }
    }

    #[test]
    fn only_an_ordinary_user_counts() {
        let from = |uid: Option<&str>, gid: Option<&str>| {
            User::from_sudo(|name| match name {
                "SUDO_UID" => uid.map(String::from),
                _ => gid.map(String::from),
            })
        };
        assert_eq!(from(Some("1000"), Some("1001")), Some(USER));
        assert!(from(Some("4294967294"), Some("1")).is_some());
        for wrong in [
            "",
            "0",
            "-1",
            "+1",
            " 1",
            "1 ",
            "1.0",
            "x",
            "4294967295",
            "4294967296",
            "\u{663}",
        ] {
            assert_eq!(from(Some(wrong), Some("1001")), None, "{wrong:?}");
            assert_eq!(from(Some("1000"), Some(wrong)), None, "{wrong:?}");
        }
        assert_eq!(from(None, Some("1001")), None);
        assert_eq!(from(Some("1000"), None), None);
    }

    /// A first message, three samples and a closing message.
    fn script(fake: &mut Fake, target: &crate::linux::Target) -> Vec<Message> {
        let part = |cpu_ticks| crate::timeline::tests::part(42, 5000, cpu_ticks, 200 * 1024);
        let mut at: crate::record::Now = serde_json::from_value(serde_json::json!({
            "awake_ns": 70_000_000_000_u64, "boot_ns": 70_000_000_000_u64,
            "utc_ms": 1_798_000_000_000_i64,
        }))
        .unwrap();
        let mut messages = vec![Message::Start(Box::new(start(target)))];
        for number in 1..=3 {
            let seen = target.sample(number == 1).unwrap();
            messages.push(Message::Sample(Box::new(Taken {
                number,
                at,
                skipped: 0,
                late: number - 1,
                readings: seen.readings,
                group: Group {
                    parts: vec![part(number)],
                    ..Group::default()
                },
                graphics: seen.look.map(|look| look.graphics),
                collector: None,
                profiling: None,
            })));
            at = at.later(100);
            fake.write(
                "42/io",
                &format!("read_bytes: 0\nwrite_bytes: {number}000\ncancelled_write_bytes: 0\n"),
            );
        }
        messages.push(Message::Calls(crate::trace::tests::system_calls()));
        messages.push(Message::End(Box::new(Closing {
            at,
            stop: serde_json::from_str(r#"{"reason": "interrupt", "exit": null}"#).unwrap(),
            taken: 3,
            skipped: 1,
            dropped: 0,
            oom_kills: Vec::new(),
            collector: None,
            profiling: None,
            calls: None,
        })));
        messages
    }

    fn sent(messages: &[Message], output: &Path) -> (u8, Report) {
        let (ours, theirs) = pair().unwrap();
        for message in messages {
            let message = serde_json::to_vec(message).unwrap();
            send(&ours, &message, SendFlags::DONTWAIT).unwrap();
        }
        // The writer reads what was sent before it notices the end.
        rustix::net::shutdown(&ours, rustix::net::Shutdown::Write).unwrap();
        let status = serve(&theirs, options(output.into()));
        (status, crate::store::open(output).unwrap().0)
    }

    #[test]
    fn both_ways_give_the_same_report() {
        let (mut fake, target) = Fake::new("same");
        let messages = script(&mut fake, &target);
        let (status, received) = sent(&messages, &fake.path.join("sent"));
        assert_eq!(status, OK);

        let here = fake.path.join("here");
        let mut writer = None;
        for message in messages {
            match message {
                Message::Start(start) => {
                    writer = Writer::new(options(here.clone()), *start, None, None).ok();
                }
                Message::Sample(taken) => writer.as_mut().unwrap().take(*taken).unwrap(),
                Message::End(closing) => {
                    assert_eq!(writer.take().unwrap().finish(Some(*closing)), OK);
                }
                Message::Calls(calls) => writer.as_mut().unwrap().note_calls(Some(calls)),
                Message::Cancel(_) => unreachable!(),
            }
        }
        let (direct, _) = crate::store::open(&here).unwrap();
        let comparable = |mut report: Report| {
            report.saved_utc = report.started_utc;
            let mut json = serde_json::to_value(&report).unwrap();
            json.as_object_mut().unwrap().remove("analyzer");
            json
        };
        assert_eq!(direct.recent.len(), 3);
        assert_eq!(comparable(received), comparable(direct));
    }

    #[test]
    fn a_connection_that_closes_early_is_reported() {
        let (mut fake, target) = Fake::new("closes");
        let mut messages = script(&mut fake, &target);
        messages.pop();
        let (status, report) = sent(&messages, &fake.path.join("lost"));
        assert_eq!(status, FAILED);
        assert_eq!(report.stop.unwrap().reason, StopReason::ConnectionLost);
        assert_eq!(report.samples.dropped_at_end, Some(Loss::Unknown));
        assert_eq!((report.recent.len(), report.duration_ms), (3, 200));

        messages.truncate(1);
        let (ours, theirs) = pair().unwrap();
        let first = serde_json::to_vec(&messages[0]).unwrap();
        send(&ours, &first, SendFlags::empty()).unwrap();
        drop(ours);
        let nothing = fake.path.join("nothing");
        assert_eq!(serve(&theirs, options(nothing.clone())), FAILED);
        assert!(!nothing.exists());
    }

    #[test]
    fn a_sample_of_very_many_processes_arrives() {
        let (mut fake, target) = Fake::new("many");
        for (count, name, arrives) in [
            (1000, "a usual name 15", true),
            (
                crate::tree::MOST as u32,
                "\u{1}\u{2}\u{3}\u{4}\u{5}\u{6}\u{7}",
                false,
            ),
        ] {
            let (socket, theirs) = pair().unwrap();
            let mut connection = Connection {
                writer: Command::new("true").spawn().unwrap(),
                socket,
                dropped: 0,
                has_begun: false,
            };
            let Some(Message::Sample(mut taken)) = script(&mut fake, &target).into_iter().nth(1)
            else {
                panic!("no sample");
            };
            let largest = |pid| crate::timeline::Part {
                pid: 4_194_304 - pid,
                start_ticks: 9_999_999_999,
                name: Some(name.into()),
                cpu_ticks: 9_999_999_999,
                memory: Some(9_999_999_999_999),
                gpu: None,
            };
            taken.group.parts = (0..count).map(largest).collect();
            connection.take(*taken).unwrap();
            assert_eq!(connection.dropped, 0);

            let mut buffer = vec![0; LARGEST_MESSAGE];
            let (length, _) = recv(&theirs, buffer.as_mut_slice(), RecvFlags::DONTWAIT).unwrap();
            let received = serde_json::from_slice(&buffer[..length]).unwrap();
            let Message::Sample(received) = received else {
                panic!("another message");
            };
            assert_eq!(received.group.parts.len(), count as usize);
            let sent = arrives.then_some(name);
            assert_eq!(received.group.parts[0].name.as_deref(), sent);
            connection.writer.wait().unwrap();
        }
    }

    #[test]
    fn a_second_ctrl_c_comes_before_the_final_save() {
        let (mut fake, target) = Fake::new("forced");
        let (socket, theirs) = pair().unwrap();
        let writer = Command::new("sleep").arg("60").spawn().unwrap();
        let connection = Connection {
            writer,
            socket,
            dropped: 0,
            has_begun: true,
        };
        let Some(Message::End(closing)) = script(&mut fake, &target).pop() else {
            panic!("no end");
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        assert_eq!(
            connection.close(*closing, deadline, &two_interrupts()),
            FAILED
        );
        let received = recv(&theirs, &mut [0; 1][..], RecvFlags::DONTWAIT);
        assert!(
            matches!(received, Ok((0, _))),
            "the writer was told to finish"
        );
    }

    #[test]
    fn a_full_queue_drops_samples_without_waiting() {
        let (mut fake, target) = Fake::new("queue");
        let (socket, theirs) = pair().unwrap();
        let writer = Command::new("sleep").arg("60").stdin(theirs).spawn();
        let mut connection = Connection {
            writer: writer.unwrap(),
            socket,
            dropped: 0,
            has_begun: false,
        };
        while connection.dropped < 3 {
            for message in script(&mut fake, &target) {
                if let Message::Sample(taken) = message {
                    let before = Instant::now();
                    connection.take(*taken).unwrap();
                    assert!(before.elapsed() < Duration::from_millis(500));
                }
            }
        }
        let deadline = Instant::now() + Duration::from_millis(200);
        assert_eq!(connection.cancel(3, deadline, &no_signals()), FAILED);
        assert!(deadline.elapsed() < Duration::from_secs(2));
    }
}
