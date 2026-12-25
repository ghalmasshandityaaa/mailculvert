//! What the process, its container and the host use right now.
//!
//! These values are read when somebody asks and are not stored. One that cannot be read is absent and
//! says why.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use mailculvert_domain::time::Timestamp;
use serde::Serialize;
use sysinfo::{
    DiskRefreshKind, Disks, MemoryRefreshKind, Pid, ProcessRefreshKind, ProcessesToUpdate, System,
};

use crate::catalogue::codes;

codes! {
    /// Whose value it is.
    Origin {
        Process = "process",
        /// The control group (cgroup v2) of the process.
        Container = "container",
        Host = "host",
    }

    Gauge {
        CpuSeconds = "cpu_seconds",
        /// Cores kept busy since the last reading.
        CpuCores = "cpu_cores",
        CpuLimitCores = "cpu_limit_cores",
        /// Of a process the resident set (RSS).
        MemoryBytes = "memory_bytes",
        MemoryLimitBytes = "memory_limit_bytes",
        MemoryAvailableBytes = "memory_available_bytes",
        OpenFiles = "open_files",
        OpenFilesLimit = "open_files_limit",
        Threads = "threads",
        /// The files in the data directory.
        DataBytes = "data_bytes",
        /// Of the file system that holds the data directory.
        DiskTotalBytes = "disk_total_bytes",
        DiskFreeBytes = "disk_free_bytes",
        /// Since the start of the network namespace, without the loopback interface.
        NetworkReceivedBytes = "network_received_bytes",
        NetworkSentBytes = "network_sent_bytes",
        UptimeSeconds = "uptime_seconds",
        PoolConnections = "pool_connections",
        PoolConnectionsIdle = "pool_connections_idle",
        SmtpSessions = "smtp_sessions",
        WorkersBusy = "workers_busy",
        Workers = "workers",
        QueueDepth = "queue_depth",
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Reading {
    pub gauge: Gauge,
    pub origin: Origin,
    pub value: Option<f64>,
    /// Why there is no value.
    pub reason: Option<&'static str>,
}

/// What only the program itself knows. `None` for a part that does not run in this process.
#[derive(Clone, Copy, Debug, Default)]
pub struct Application {
    pub pool_connections: Option<u64>,
    pub pool_connections_idle: Option<u64>,
    pub smtp_sessions: Option<u64>,
    pub workers_busy: Option<u64>,
    pub workers: Option<u64>,
    pub queue_depth: Option<u64>,
}

type Value = Result<f64, &'static str>;

const UNREADABLE: &str = "the system does not show it";
const NO_CGROUP: &str = "there is no control group (cgroup v2)";
const NO_LIMIT: &str = "no limit is set";
const NOT_REPORTED: &str = "this process does not run it";
const FIRST_READING: &str = "needs two readings";

/// Takes the readings. Keep one for the life of the process, because use of the CPU is a difference.
pub struct Meter {
    root: PathBuf,
    data: PathBuf,
    started_at: Timestamp,
    /// Time and CPU seconds of the process and of the container.
    last: Option<(Timestamp, [Value; 2])>,
}

impl Meter {
    /// `data` is the data directory.
    pub fn new(data: PathBuf, started_at: Timestamp) -> Self {
        Self {
            root: "/".into(),
            data,
            started_at,
            last: None,
        }
    }

    /// Reads files and walks through the data directory, so call it where blocking is allowed.
    pub fn read(&mut self, application: &Application, now: Timestamp) -> Vec<Reading> {
        use Origin::{Container, Host, Process};
        let own = own_process();
        let cgroup = self.cgroup();
        let in_cgroup = |name: &str| {
            let path = cgroup.as_ref().ok_or(NO_CGROUP)?.join(name);
            fs::read_to_string(path).map_err(|_| UNREADABLE)
        };
        let limit = |name: &str| in_cgroup(name).and_then(|text| parse_limit(&text));
        let cpu = [
            own.map(|(seconds, _)| seconds),
            in_cgroup("cpu.stat").and_then(|text| cpu_seconds(&text)),
        ];
        let cores = |i: usize| -> Value {
            let (then, before) = self.last.as_ref().ok_or(FIRST_READING)?;
            let seconds = now.since(*then).as_secs_f64();
            let used = cpu[i]? - before[i]?;
            if seconds > 0.0 && used >= 0.0 {
                Ok(used / seconds)
            } else {
                Err(FIRST_READING)
            }
        };
        let memory = host_memory();
        let network = self.proc("net/dev").map(|text| traffic(&text));
        // In a namespace of its own, the control group of the container is the root of what it sees. The
        // root of a host has no such file.
        let is_contained = self.root.join("sys/fs/cgroup/memory.current").exists();
        let network_of = if is_contained { Container } else { Host };
        let disk = self.disk();
        let data = size(&self.data).map(|bytes| bytes as f64);
        let known = |value: Option<u64>| value.map(|v| v as f64).ok_or(NOT_REPORTED);
        let limits = self.proc("limits");
        let uptime = now.since(self.started_at).as_secs_f64();
        let readings = [
            (Gauge::CpuSeconds, Process, cpu[0]),
            (Gauge::CpuSeconds, Container, cpu[1]),
            (Gauge::CpuCores, Process, cores(0)),
            (Gauge::CpuCores, Container, cores(1)),
            (
                Gauge::CpuLimitCores,
                Container,
                in_cgroup("cpu.max").and_then(|text| cpu_limit(&text)),
            ),
            (Gauge::MemoryBytes, Process, own.map(|(_, bytes)| bytes)),
            (Gauge::MemoryBytes, Container, limit("memory.current")),
            (Gauge::MemoryLimitBytes, Container, limit("memory.max")),
            (Gauge::MemoryLimitBytes, Host, memory.map(|(all, _)| all)),
            (
                Gauge::MemoryAvailableBytes,
                Host,
                memory.map(|(_, available)| available),
            ),
            (Gauge::OpenFiles, Process, self.open_files()),
            (
                Gauge::OpenFilesLimit,
                Process,
                limits.and_then(|text| files_limit(&text)),
            ),
            (
                Gauge::Threads,
                Process,
                self.proc("status").and_then(|text| threads(&text)),
            ),
            (Gauge::DataBytes, Process, data.map_err(|_| UNREADABLE)),
            (Gauge::DiskTotalBytes, Host, disk.map(|(total, _)| total)),
            (Gauge::DiskFreeBytes, Host, disk.map(|(_, free)| free)),
            (
                Gauge::NetworkReceivedBytes,
                network_of,
                network.map(|(received, _)| received),
            ),
            (
                Gauge::NetworkSentBytes,
                network_of,
                network.map(|(_, sent)| sent),
            ),
            (Gauge::UptimeSeconds, Process, Ok(uptime)),
            (
                Gauge::PoolConnections,
                Process,
                known(application.pool_connections),
            ),
            (
                Gauge::PoolConnectionsIdle,
                Process,
                known(application.pool_connections_idle),
            ),
            (
                Gauge::SmtpSessions,
                Process,
                known(application.smtp_sessions),
            ),
            (Gauge::WorkersBusy, Process, known(application.workers_busy)),
            (Gauge::Workers, Process, known(application.workers)),
            (Gauge::QueueDepth, Process, known(application.queue_depth)),
        ];
        self.last = Some((now, cpu));
        let readings = readings.into_iter();
        let reading = |(gauge, origin, value): (Gauge, Origin, Value)| Reading {
            gauge,
            origin,
            value: value.ok(),
            reason: value.err(),
        };
        readings.map(reading).collect()
    }

    fn proc(&self, name: &str) -> Result<String, &'static str> {
        let path = self.root.join("proc/self").join(name);
        fs::read_to_string(path).map_err(|_| UNREADABLE)
    }

    /// The directory of the process's control group.
    fn cgroup(&self) -> Option<PathBuf> {
        let groups = self.proc("cgroup").ok()?;
        let path = groups.lines().find_map(|line| line.strip_prefix("0::/"))?;
        let directory = self.root.join("sys/fs/cgroup").join(path);
        // Only controllers that are switched on have their files; without any this is not a container.
        directory.join("cpu.stat").exists().then_some(directory)
    }

    fn open_files(&self) -> Value {
        let files = fs::read_dir(self.root.join("proc/self/fd"));
        // One of them is the directory being read.
        let files = files.map_err(|_| UNREADABLE)?.count().saturating_sub(1);
        Ok(files as f64)
    }

    /// Total and free bytes. The free ones are those an ordinary user may still write.
    fn disk(&self) -> Result<(f64, f64), &'static str> {
        const UNKNOWN: &str = "the file system of the data directory was not found";
        let data = self.data.canonicalize().map_err(|_| UNKNOWN)?;
        // Asked separately, because the list of disks leaves some kinds of file systems out, and the disk
        // around one of those would be the wrong answer.
        let mounts = self.proc("mounts")?;
        let mounts = mounts.lines().filter_map(|line| line.split(' ').nth(1));
        let mounts = mounts.map(|path| PathBuf::from(path.replace("\\040", " ")));
        let around = mounts.filter(|path| data.starts_with(path));
        let around = around.max_by_key(|path| path.as_os_str().len());
        let around = around.ok_or(UNKNOWN)?;
        let disks = DiskRefreshKind::nothing().with_storage();
        let disks = Disks::new_with_refreshed_list_specifics(disks).map_err(|_| UNREADABLE)?;
        let mut disks = disks.iter();
        let disk = disks.find(|disk| disk.mount_point() == around);
        let disk = disk.ok_or(UNKNOWN)?;
        Ok((disk.total_space() as f64, disk.available_space() as f64))
    }
}

/// CPU seconds and resident bytes.
fn own_process() -> Result<(f64, f64), &'static str> {
    let pid = Pid::from_u32(std::process::id());
    let mut system = System::new().map_err(|_| UNREADABLE)?;
    let kind = ProcessRefreshKind::nothing().with_cpu().with_memory();
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        false,
        kind.without_tasks(),
    );
    let process = system.process(pid).ok_or(UNREADABLE)?;
    let seconds = process.accumulated_cpu_time() as f64 / 1000.0;
    Ok((seconds, process.memory() as f64))
}

/// All and available bytes.
fn host_memory() -> Result<(f64, f64), &'static str> {
    let mut system = System::new().map_err(|_| UNREADABLE)?;
    system.refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());
    match system.total_memory() {
        0 => Err(UNREADABLE),
        all => Ok((all as f64, system.available_memory() as f64)),
    }
}

fn parse_number(text: &str) -> Value {
    text.trim().parse().map_err(|_| UNREADABLE)
}

fn parse_limit(text: &str) -> Value {
    if text.trim() == "max" {
        return Err(NO_LIMIT);
    }
    parse_number(text)
}

fn cpu_seconds(stat: &str) -> Value {
    let micros = stat.lines().find_map(|l| l.strip_prefix("usage_usec "));
    Ok(parse_number(micros.ok_or(UNREADABLE)?)? / 1e6)
}

fn cpu_limit(max: &str) -> Value {
    let (quota, period) = max.trim().split_once(' ').ok_or(UNREADABLE)?;
    Ok(parse_limit(quota)? / parse_number(period)?)
}

fn threads(status: &str) -> Value {
    let threads = status.lines().find_map(|l| l.strip_prefix("Threads:"));
    parse_number(threads.ok_or(UNREADABLE)?)
}

fn files_limit(limits: &str) -> Value {
    let mut lines = limits.lines();
    let line = lines.find_map(|line| line.strip_prefix("Max open files"));
    let soft = line.and_then(|line| line.split_whitespace().next());
    match soft.ok_or(UNREADABLE)? {
        "unlimited" => Err(NO_LIMIT),
        number => parse_number(number),
    }
}

/// Received and sent bytes of all interfaces but the loopback.
fn traffic(dev: &str) -> (f64, f64) {
    let interfaces = dev.lines().filter_map(|line| line.split_once(':'));
    let real = interfaces.filter(|(name, _)| name.trim() != "lo");
    real.fold((0.0, 0.0), |(received, sent), (_, numbers)| {
        let mut numbers = numbers.split_whitespace().map(|n| n.parse().unwrap_or(0.0));
        let bytes_in: f64 = numbers.next().unwrap_or(0.0);
        let bytes_out: f64 = numbers.nth(7).unwrap_or(0.0);
        (received + bytes_in, sent + bytes_out)
    })
}

/// The bytes of all files below. Files that go away meanwhile are passed over.
fn size(directory: &Path) -> io::Result<u64> {
    let mut sum = 0;
    let mut open = vec![directory.to_owned()];
    let mut is_top = true;
    while let Some(path) = open.pop() {
        let entries = match fs::read_dir(&path) {
            Ok(entries) => entries,
            Err(error) if is_top => return Err(error),
            Err(_) => continue,
        };
        is_top = false;
        for entry in entries.flatten() {
            match entry.metadata() {
                Ok(data) if data.is_dir() => open.push(entry.path()),
                Ok(data) => sum += data.len(),
                Err(_) => {}
            }
        }
    }
    Ok(sum)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(readings: &[Reading], gauge: Gauge, origin: Origin) -> Value {
        let mut of = readings.iter();
        let reading = of.find(|r| r.gauge == gauge && r.origin == origin).unwrap();
        assert_ne!(reading.value.is_some(), reading.reason.is_some());
        reading.value.ok_or(reading.reason.unwrap_or_default())
    }

    fn write(root: &Path, name: &str, text: &str) {
        let path = root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn at(seconds: i64) -> Timestamp {
        Timestamp::from_micros(seconds * 1_000_000)
    }

    #[test]
    fn reads_the_control_group_and_says_why_a_value_is_missing() {
        let directory = crate::tests::support::Directory::new();
        let root = directory.path();
        write(root, "proc/self/cgroup", "0::/\n");
        write(root, "proc/self/status", "Name:\tx\nThreads:\t9\n");
        write(
            root,
            "proc/self/net/dev",
            "Inter-| Receive | Transmit\n face |bytes\n    lo: 7 1 0 0 0 0 0 0 7 1 0 0 0 0 0 0\n  \
             eth0: 1000 1 0 0 0 0 0 0 500 1 0 0 0 0 0 0\n",
        );
        write(
            root,
            "sys/fs/cgroup/cpu.stat",
            "usage_usec 5000000\nuser_usec 1\n",
        );
        write(root, "sys/fs/cgroup/cpu.max", "150000 100000\n");
        write(root, "sys/fs/cgroup/memory.current", "1048576\n");
        write(root, "sys/fs/cgroup/memory.max", "max\n");
        write(root, "data/a/b", "12345");
        let mut meter = Meter::new(root.join("data"), at(0));
        meter.root = root.to_owned();

        let application = Application {
            queue_depth: Some(0),
            ..Application::default()
        };
        let first = meter.read(&application, at(10));
        let of = |gauge, origin| value(&first, gauge, origin);
        assert_eq!(of(Gauge::CpuSeconds, Origin::Container), Ok(5.0));
        assert_eq!(of(Gauge::CpuCores, Origin::Container), Err(FIRST_READING));
        assert_eq!(of(Gauge::CpuLimitCores, Origin::Container), Ok(1.5));
        assert_eq!(of(Gauge::MemoryBytes, Origin::Container), Ok(1_048_576.0));
        assert_eq!(
            of(Gauge::MemoryLimitBytes, Origin::Container),
            Err(NO_LIMIT)
        );
        assert_eq!(of(Gauge::Threads, Origin::Process), Ok(9.0));
        assert_eq!(of(Gauge::DataBytes, Origin::Process), Ok(5.0));
        assert_eq!(
            of(Gauge::NetworkReceivedBytes, Origin::Container),
            Ok(1000.0)
        );
        assert_eq!(of(Gauge::NetworkSentBytes, Origin::Container), Ok(500.0));
        assert_eq!(of(Gauge::UptimeSeconds, Origin::Process), Ok(10.0));
        assert_eq!(of(Gauge::OpenFiles, Origin::Process), Err(UNREADABLE));
        assert_eq!(of(Gauge::QueueDepth, Origin::Process), Ok(0.0));
        assert_eq!(of(Gauge::SmtpSessions, Origin::Process), Err(NOT_REPORTED));

        write(root, "sys/fs/cgroup/cpu.stat", "usage_usec 8000000\n");
        let second = meter.read(&application, at(12));
        assert_eq!(value(&second, Gauge::CpuCores, Origin::Container), Ok(1.5));

        fs::remove_dir_all(root.join("sys")).unwrap();
        fs::remove_dir_all(root.join("data")).unwrap();
        let third = meter.read(&application, at(14));
        let of = |gauge, origin| value(&third, gauge, origin);
        assert_eq!(of(Gauge::MemoryBytes, Origin::Container), Err(NO_CGROUP));
        assert_eq!(of(Gauge::DataBytes, Origin::Process), Err(UNREADABLE));
    }

    #[test]
    fn reads_the_process_that_runs_this_test() {
        let directory = crate::tests::support::Directory::new();
        let mut meter = Meter::new(directory.path().to_owned(), at(0));
        let readings = meter.read(&Application::default(), at(1));
        for (gauge, origin) in [
            (Gauge::CpuSeconds, Origin::Process),
            (Gauge::MemoryBytes, Origin::Process),
            (Gauge::OpenFiles, Origin::Process),
            (Gauge::OpenFilesLimit, Origin::Process),
            (Gauge::Threads, Origin::Process),
            (Gauge::MemoryLimitBytes, Origin::Host),
            (Gauge::MemoryAvailableBytes, Origin::Host),
        ] {
            let value = value(&readings, gauge, origin);
            assert!(value.is_ok_and(|v| v >= 0.0), "{gauge:?} {value:?}");
        }
        let total = value(&readings, Gauge::DiskTotalBytes, Origin::Host).unwrap();
        let free = value(&readings, Gauge::DiskFreeBytes, Origin::Host).unwrap();
        assert!(0.0 < free && free <= total);
    }
}
