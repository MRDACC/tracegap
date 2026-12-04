// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

//! Cilium Tetragon JSONL reader.
//!
//! Tetragon events are large (process credentials, namespaces, capabilities, parent process, ...)
//! but the correlator only needs a handful of fields. Instead of materialising a full
//! `serde_json::Value` tree per line, events are decoded with hand-written, *lenient* visitors that
//! keep only the required fields and skip everything else without allocating. The visitors mirror
//! the semantics of the `Value::get(..).and_then(Value::as_*)` accessors exactly: a field of an
//! unexpected JSON type is treated as absent instead of failing the whole stream, and duplicate
//! keys resolve to the last occurrence. Large files are streamed in blocks and parsed in parallel.

use super::{
    EventKind, TelemetryEvent, TelemetrySensor, collect_canaries, is_path_like, is_synthetic,
};
use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::marker::PhantomData;
use std::path::Path;

/// Bytes read from disk per streaming block (each block is cut at the last newline).
const BLOCK_SIZE: usize = 16 * 1024 * 1024;
/// Below this many bytes a chunk is parsed on the calling thread (thread start-up is not worth it).
const PARALLEL_THRESHOLD: usize = 512 * 1024;
/// Upper bound on worker threads used for parsing.
const MAX_THREADS: usize = 16;

/// Cilium Tetragon JSONL log reader and event normalizer.
#[derive(Debug, Default, Clone, Copy)]
pub struct TetragonSensor;

impl TelemetrySensor for TetragonSensor {
    fn name(&self) -> &'static str {
        "tetragon"
    }

    fn read_jsonl_file(&self, path: &Path) -> Result<Vec<TelemetryEvent>, String> {
        let read_err =
            |e: &dyn fmt::Display| format!("failed to read Tetragon log {}: {e}", path.display());
        let mut file = File::open(path).map_err(|e| read_err(&e))?;

        let mut events = Vec::new();
        let mut lines_before = 0usize;
        let mut buf: Vec<u8> = Vec::new();
        let mut eof = false;

        while !eof {
            // Fill the buffer up to BLOCK_SIZE (plus any carried-over partial line).
            let target = buf.len() + BLOCK_SIZE;
            while buf.len() < target {
                let start = buf.len();
                buf.resize(target, 0);
                match file.read(&mut buf[start..]) {
                    Ok(0) => {
                        buf.truncate(start);
                        eof = true;
                        break;
                    }
                    Ok(n) => buf.truncate(start + n),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => buf.truncate(start),
                    Err(e) => return Err(read_err(&e)),
                }
            }

            // Parse up to the last complete line; carry the remainder into the next block.
            let cut = if eof {
                buf.len()
            } else {
                match buf.iter().rposition(|&b| b == b'\n') {
                    Some(pos) => pos + 1,
                    None => continue, // a single line longer than the block: keep reading
                }
            };

            let text = std::str::from_utf8(&buf[..cut])
                .map_err(|_| read_err(&"stream did not contain valid UTF-8"))?;
            parse_chunk_parallel(text, lines_before, &mut events)?;
            lines_before += text.lines().count();
            buf.drain(..cut);
        }

        Ok(events)
    }

    fn parse_jsonl_str(&self, content: &str) -> Result<Vec<TelemetryEvent>, String> {
        let mut events = Vec::new();
        parse_chunk_parallel(content, 0, &mut events)?;
        Ok(events)
    }
}

/// Parses every line of `content`, splitting large inputs across threads.
/// Results (and the reported error, if any) are identical to sequential parsing.
fn parse_chunk_parallel(
    content: &str,
    lines_before: usize,
    out: &mut Vec<TelemetryEvent>,
) -> Result<(), String> {
    let threads = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(MAX_THREADS)
        .min(content.len() / PARALLEL_THRESHOLD)
        .max(1);

    if threads == 1 {
        return parse_lines(content, lines_before, out);
    }

    // Split into roughly equal sub-chunks on line boundaries.
    let mut pieces: Vec<&str> = Vec::with_capacity(threads);
    let approx = content.len() / threads;
    let mut rest = content;
    while pieces.len() + 1 < threads && rest.len() > approx {
        // Search bytes (not `str` slicing) so `approx` may fall inside a multi-byte character.
        let split = match rest.as_bytes()[approx..].iter().position(|&b| b == b'\n') {
            Some(off) => approx + off + 1,
            None => break,
        };
        let (head, tail) = rest.split_at(split);
        pieces.push(head);
        rest = tail;
    }
    pieces.push(rest);

    // Each sub-chunk except possibly the last ends with '\n', so `lines().count()` gives its line count.
    let mut bases = Vec::with_capacity(pieces.len());
    let mut base = lines_before;
    for piece in &pieces {
        bases.push(base);
        base += piece.lines().count();
    }

    let results: Vec<Result<Vec<TelemetryEvent>, String>> = std::thread::scope(|scope| {
        let handles: Vec<_> = pieces
            .iter()
            .zip(&bases)
            .map(|(piece, &base)| {
                scope.spawn(move || {
                    let mut local = Vec::new();
                    parse_lines(piece, base, &mut local).map(|()| local)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("Tetragon parser worker panicked".to_string()))
            })
            .collect()
    });

    // Pieces are in file order, so the first error is the earliest one in the stream.
    for res in results {
        out.extend(res?);
    }
    Ok(())
}

fn parse_lines(
    content: &str,
    lines_before: usize,
    out: &mut Vec<TelemetryEvent>,
) -> Result<(), String> {
    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let root: RawRoot = serde_json::from_str(line).map_err(|e| {
            format!(
                "invalid JSON on line {} of Tetragon stream: {e}",
                lines_before + idx + 1
            )
        })?;
        if let Some(ev) = root.into_event() {
            out.push(ev);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Raw (borrow-free, minimal) Tetragon event model
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct RawRoot {
    time: Option<String>,
    exec: Option<RawPayload>,
    kprobe: Option<RawPayload>,
    tracepoint: Option<RawPayload>,
    lsm: Option<RawPayload>,
    exit: Option<RawPayload>,
}

#[derive(Default)]
struct RawPayload {
    process: RawProcess,
    policy_name: Option<String>,
    function_name: Option<String>,
    subsys: Option<String>,
    event: Option<String>,
    args: Vec<RawArg>,
    /// Kprobe return value (`return: true` + `returnArg`), e.g. the child PID of `clone`.
    ret: RawArg,
    canary: Option<String>,
}

#[derive(Default)]
struct RawProcess {
    pid: Option<u64>,
    binary: Option<String>,
    arguments: Option<String>,
    user_ns: Option<u64>,
}

#[derive(Default)]
struct RawArg {
    string_arg: Option<String>,
    file_path: Option<String>,
    binprm_path: Option<String>,
    sock_daddr: Option<String>,
    sock_dport: Option<u64>,
    sockaddr: RawSockAddr,
    int_values: [Option<i64>; INT_ARG_KEYS.len()],
}

/// Tetragon numeric argument keys whose values are kept for PID correlation (in this order).
const INT_ARG_KEYS: [&str; 4] = ["int_arg", "uint_arg", "long_arg", "size_arg"];

impl RawRoot {
    fn into_event(self) -> Option<TelemetryEvent> {
        let (kind, payload) = if let Some(p) = self.exec {
            (EventKind::Exec, p)
        } else if let Some(p) = self.kprobe {
            (EventKind::Kprobe, p)
        } else if let Some(p) = self.tracepoint {
            (EventKind::Tracepoint, p)
        } else if let Some(p) = self.lsm {
            (EventKind::Lsm, p)
        } else {
            (EventKind::Exit, self.exit?)
        };

        let RawPayload {
            process,
            policy_name,
            function_name,
            subsys,
            event,
            args,
            ret,
            canary,
        } = payload;

        let pid = process.pid.and_then(|n| u32::try_from(n).ok());
        let binary = process.binary;
        let arguments = process.arguments;
        let user_ns = process.user_ns;

        let function_name = match kind {
            EventKind::Tracepoint => match (subsys, event) {
                (Some(s), Some(e)) => Some(format!("{s}:{e}")),
                (None, Some(e)) => Some(e),
                _ => None,
            },
            _ => function_name,
        };

        let mut paths = Vec::new();
        let mut destinations = Vec::new();
        let mut string_args = Vec::new();
        let mut int_args = Vec::new();

        for arg in args {
            if let Some(s) = arg.string_arg {
                if is_path_like(&s) {
                    paths.push(s.clone());
                }
                string_args.push(s);
            }
            if let Some(p) = arg.file_path {
                paths.push(p);
            }
            if let Some(p) = arg.binprm_path {
                paths.push(p);
            }
            if let (Some(ip), Some(port)) = (arg.sock_daddr, arg.sock_dport) {
                destinations.push(format!("{ip}:{port}"));
            }
            if let (Some(ip), Some(port)) = (arg.sockaddr.addr, arg.sockaddr.port) {
                destinations.push(format!("{ip}:{port}"));
            }
            int_args.extend(arg.int_values.into_iter().flatten());
        }
        int_args.extend(ret.int_values.into_iter().flatten());

        let canaries = collect_canaries(
            binary.as_deref(),
            arguments.as_deref(),
            &paths,
            &string_args,
            canary,
        );
        let synthetic_path = is_synthetic(binary.as_deref(), &paths);

        Some(TelemetryEvent {
            sensor: "tetragon".to_string(),
            kind,
            timestamp: self.time,
            function_name,
            policy_name,
            pid,
            binary,
            arguments,
            paths,
            destinations,
            canaries,
            synthetic_path,
            int_args,
            user_ns,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Lenient serde plumbing
// ---------------------------------------------------------------------------------------------

/// Map-key seed resolving a key to its index in a static field list (`None` = unknown key).
#[derive(Clone, Copy)]
struct FieldSeed(&'static [&'static str]);

impl<'de> DeserializeSeed<'de> for FieldSeed {
    type Value = Option<usize>;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_identifier(self)
    }
}

impl Visitor<'_> for FieldSeed {
    type Value = Option<usize>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a field name")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(self.0.iter().position(|f| *f == v))
    }
}

/// A JSON object decoded field-by-field; anything else decodes to `Default`.
trait FromMap: Default {
    const FIELDS: &'static [&'static str];
    fn set<'de, A: MapAccess<'de>>(&mut self, field: usize, map: &mut A) -> Result<(), A::Error>;
}

/// Wrapper that accepts any JSON value: objects are decoded via `FromMap`, other values yield
/// `T::default()` (mirroring `Value::get` returning `None` on non-objects).
struct Obj<T>(T);

impl<'de, T: FromMap> Deserialize<'de> for Obj<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T>(PhantomData<T>);
        impl<'de, T: FromMap> Visitor<'de> for V<T> {
            type Value = T;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<T, A::Error> {
                let mut out = T::default();
                while let Some(key) = map.next_key_seed(FieldSeed(T::FIELDS))? {
                    match key {
                        Some(idx) => out.set(idx, &mut map)?,
                        None => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(out)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<T, A::Error> {
                drain_seq(seq).map(|()| T::default())
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<T, E> {
                Ok(T::default())
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<T, E> {
                Ok(T::default())
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<T, E> {
                Ok(T::default())
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<T, E> {
                Ok(T::default())
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<T, E> {
                Ok(T::default())
            }
            fn visit_unit<E: de::Error>(self) -> Result<T, E> {
                Ok(T::default())
            }
        }
        d.deserialize_any(V(PhantomData)).map(Obj)
    }
}

/// Array of objects; a non-array decodes to an empty list (mirrors `Value::as_array`).
struct ObjList<T>(Vec<T>);

impl<'de, T: FromMap> Deserialize<'de> for ObjList<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T>(PhantomData<T>);
        impl<'de, T: FromMap> Visitor<'de> for V<T> {
            type Value = Vec<T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
                let mut out = Vec::new();
                while let Some(Obj(item)) = seq.next_element::<Obj<T>>()? {
                    out.push(item);
                }
                Ok(out)
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Vec<T>, A::Error> {
                drain_map(map).map(|()| Vec::new())
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Vec<T>, E> {
                Ok(Vec::new())
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Vec<T>, E> {
                Ok(Vec::new())
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Vec<T>, E> {
                Ok(Vec::new())
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Vec<T>, E> {
                Ok(Vec::new())
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Vec<T>, E> {
                Ok(Vec::new())
            }
            fn visit_unit<E: de::Error>(self) -> Result<Vec<T>, E> {
                Ok(Vec::new())
            }
        }
        d.deserialize_any(V(PhantomData)).map(ObjList)
    }
}

/// Scalar extracted leniently from any JSON value (wrong types yield `None`).
struct Lenient<T>(Option<T>);

/// Conversion rules mirroring `Value::as_str`, `Value::as_u64` and `Value::as_i64`.
trait LenientScalar: Sized {
    fn from_str(_: &str) -> Option<Self> {
        None
    }
    fn from_u64(_: u64) -> Option<Self> {
        None
    }
    fn from_i64(_: i64) -> Option<Self> {
        None
    }
}

impl LenientScalar for String {
    fn from_str(v: &str) -> Option<Self> {
        Some(v.to_owned())
    }
}

impl LenientScalar for u64 {
    fn from_u64(v: u64) -> Option<Self> {
        Some(v)
    }
    fn from_i64(v: i64) -> Option<Self> {
        u64::try_from(v).ok()
    }
}

/// Numeric hook arguments. Tetragon encodes 64-bit values (`size_arg`, `long_arg`) as JSON strings,
/// following the protobuf JSON mapping.
impl LenientScalar for i64 {
    fn from_str(v: &str) -> Option<Self> {
        v.parse().ok()
    }
    fn from_u64(v: u64) -> Option<Self> {
        i64::try_from(v).ok()
    }
    fn from_i64(v: i64) -> Option<Self> {
        Some(v)
    }
}

impl<'de, T: LenientScalar> Deserialize<'de> for Lenient<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T>(PhantomData<T>);
        impl<'de, T: LenientScalar> Visitor<'de> for V<T> {
            type Value = Option<T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Option<T>, E> {
                Ok(T::from_str(v))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Option<T>, E> {
                Ok(T::from_u64(v))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Option<T>, E> {
                Ok(T::from_i64(v))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Option<T>, E> {
                Ok(None)
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Option<T>, E> {
                Ok(None)
            }
            fn visit_unit<E: de::Error>(self) -> Result<Option<T>, E> {
                Ok(None)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Option<T>, A::Error> {
                drain_seq(seq).map(|()| None)
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Option<T>, A::Error> {
                drain_map(map).map(|()| None)
            }
        }
        d.deserialize_any(V(PhantomData)).map(Lenient)
    }
}

fn drain_seq<'de, A: SeqAccess<'de>>(mut seq: A) -> Result<(), A::Error> {
    while seq.next_element::<IgnoredAny>()?.is_some() {}
    Ok(())
}

fn drain_map<'de, A: MapAccess<'de>>(mut map: A) -> Result<(), A::Error> {
    while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
    Ok(())
}

fn lenient<'de, A: MapAccess<'de>, T: LenientScalar>(map: &mut A) -> Result<Option<T>, A::Error> {
    map.next_value::<Lenient<T>>().map(|l| l.0)
}

impl<'de> Deserialize<'de> for RawRoot {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Obj::<RawRoot>::deserialize(d).map(|o| o.0)
    }
}

impl FromMap for RawRoot {
    const FIELDS: &'static [&'static str] = &[
        "time",
        "process_exec",
        "process_kprobe",
        "process_tracepoint",
        "process_lsm",
        "process_exit",
    ];
    fn set<'de, A: MapAccess<'de>>(&mut self, field: usize, map: &mut A) -> Result<(), A::Error> {
        let payload = |map: &mut A| map.next_value::<Obj<RawPayload>>().map(|o| Some(o.0));
        match field {
            0 => self.time = lenient(map)?,
            1 => self.exec = payload(map)?,
            2 => self.kprobe = payload(map)?,
            3 => self.tracepoint = payload(map)?,
            4 => self.lsm = payload(map)?,
            _ => self.exit = payload(map)?,
        }
        Ok(())
    }
}

impl FromMap for RawPayload {
    const FIELDS: &'static [&'static str] = &[
        "process",
        "policy_name",
        "function_name",
        "subsys",
        "event",
        "args",
        "canary",
        "return",
    ];
    fn set<'de, A: MapAccess<'de>>(&mut self, field: usize, map: &mut A) -> Result<(), A::Error> {
        match field {
            0 => self.process = map.next_value::<Obj<RawProcess>>()?.0,
            1 => self.policy_name = lenient(map)?,
            2 => self.function_name = lenient(map)?,
            3 => self.subsys = lenient(map)?,
            4 => self.event = lenient(map)?,
            5 => self.args = map.next_value::<ObjList<RawArg>>()?.0,
            6 => self.canary = lenient(map)?,
            _ => self.ret = map.next_value::<Obj<RawArg>>()?.0,
        }
        Ok(())
    }
}

impl FromMap for RawProcess {
    const FIELDS: &'static [&'static str] = &["pid", "binary", "arguments", "ns"];
    fn set<'de, A: MapAccess<'de>>(&mut self, field: usize, map: &mut A) -> Result<(), A::Error> {
        match field {
            0 => self.pid = lenient(map)?,
            1 => self.binary = lenient(map)?,
            2 => self.arguments = lenient(map)?,
            _ => self.user_ns = map.next_value::<Obj<RawNamespaces>>()?.0.user_inum,
        }
        Ok(())
    }
}

/// `process.ns` as exported with `--enable-process-ns`: only the user namespace inode is kept.
#[derive(Default)]
struct RawNamespaces {
    user_inum: Option<u64>,
}

impl FromMap for RawNamespaces {
    const FIELDS: &'static [&'static str] = &["user"];
    fn set<'de, A: MapAccess<'de>>(&mut self, _: usize, map: &mut A) -> Result<(), A::Error> {
        self.user_inum = map.next_value::<Obj<RawNamespace>>()?.0.inum;
        Ok(())
    }
}

#[derive(Default)]
struct RawNamespace {
    inum: Option<u64>,
}

impl FromMap for RawNamespace {
    const FIELDS: &'static [&'static str] = &["inum"];
    fn set<'de, A: MapAccess<'de>>(&mut self, _: usize, map: &mut A) -> Result<(), A::Error> {
        self.inum = lenient(map)?;
        Ok(())
    }
}

#[derive(Default)]
struct RawFileArg {
    path: Option<String>,
}

impl FromMap for RawFileArg {
    const FIELDS: &'static [&'static str] = &["path"];
    fn set<'de, A: MapAccess<'de>>(&mut self, _: usize, map: &mut A) -> Result<(), A::Error> {
        self.path = lenient(map)?;
        Ok(())
    }
}

#[derive(Default)]
struct RawSockArg {
    daddr: Option<String>,
    dport: Option<u64>,
}

impl FromMap for RawSockArg {
    const FIELDS: &'static [&'static str] = &["daddr", "dport"];
    fn set<'de, A: MapAccess<'de>>(&mut self, field: usize, map: &mut A) -> Result<(), A::Error> {
        match field {
            0 => self.daddr = lenient(map)?,
            _ => self.dport = lenient(map)?,
        }
        Ok(())
    }
}

/// `sockaddr_arg`: the destination passed to the `socket_connect` LSM hook.
#[derive(Default)]
struct RawSockAddr {
    addr: Option<String>,
    port: Option<u64>,
}

impl FromMap for RawSockAddr {
    const FIELDS: &'static [&'static str] = &["addr", "port"];
    fn set<'de, A: MapAccess<'de>>(&mut self, field: usize, map: &mut A) -> Result<(), A::Error> {
        match field {
            0 => self.addr = lenient(map)?,
            _ => self.port = lenient(map)?,
        }
        Ok(())
    }
}

impl FromMap for RawArg {
    const FIELDS: &'static [&'static str] = &[
        "string_arg",
        "file_arg",
        "sock_arg",
        INT_ARG_KEYS[0],
        INT_ARG_KEYS[1],
        INT_ARG_KEYS[2],
        INT_ARG_KEYS[3],
        "linux_binprm_arg",
        "sockaddr_arg",
    ];
    fn set<'de, A: MapAccess<'de>>(&mut self, field: usize, map: &mut A) -> Result<(), A::Error> {
        match field {
            0 => self.string_arg = lenient(map)?,
            1 => self.file_path = map.next_value::<Obj<RawFileArg>>()?.0.path,
            2 => {
                let sock = map.next_value::<Obj<RawSockArg>>()?.0;
                self.sock_daddr = sock.daddr;
                self.sock_dport = sock.dport;
            }
            7 => self.binprm_path = map.next_value::<Obj<RawFileArg>>()?.0.path,
            8 => self.sockaddr = map.next_value::<Obj<RawSockAddr>>()?.0,
            n => self.int_values[n - 3] = lenient(map)?,
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    /// Straightforward `serde_json::Value`-based normalizer: the original implementation, kept as
    /// the reference oracle for differential testing of the fast streaming parser.
    fn reference_normalize(root: &Value) -> Option<TelemetryEvent> {
        let timestamp = root
            .get("time")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let (kind, payload) = if let Some(v) = root.get("process_exec") {
            (EventKind::Exec, v)
        } else if let Some(v) = root.get("process_kprobe") {
            (EventKind::Kprobe, v)
        } else if let Some(v) = root.get("process_tracepoint") {
            (EventKind::Tracepoint, v)
        } else if let Some(v) = root.get("process_lsm") {
            (EventKind::Lsm, v)
        } else {
            (EventKind::Exit, root.get("process_exit")?)
        };
        let process = payload.get("process");
        let pid = process
            .and_then(|p| p.get("pid"))
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok());
        let s = |v: Option<&Value>, k: &str| {
            v.and_then(|p| p.get(k))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        };
        let user_ns = process
            .and_then(|p| p.get("ns"))
            .and_then(|n| n.get("user"))
            .and_then(|u| u.get("inum"))
            .and_then(Value::as_u64);
        let binary = s(process, "binary");
        let arguments = s(process, "arguments");
        let policy_name = s(Some(payload), "policy_name");
        let function_name = match kind {
            EventKind::Tracepoint => {
                match (s(Some(payload), "subsys"), s(Some(payload), "event")) {
                    (Some(a), Some(b)) => Some(format!("{a}:{b}")),
                    (None, Some(b)) => Some(b),
                    _ => None,
                }
            }
            _ => s(Some(payload), "function_name"),
        };
        let (mut paths, mut destinations, mut string_args, mut int_args) =
            (vec![], vec![], vec![], vec![]);
        if let Some(args) = payload.get("args").and_then(Value::as_array) {
            for arg in args {
                if let Some(s) = arg.get("string_arg").and_then(Value::as_str) {
                    string_args.push(s.to_string());
                    if is_path_like(s) {
                        paths.push(s.to_string());
                    }
                }
                for key in ["file_arg", "linux_binprm_arg"] {
                    if let Some(p) = arg
                        .get(key)
                        .and_then(|f| f.get("path"))
                        .and_then(Value::as_str)
                    {
                        paths.push(p.to_string());
                    }
                }
                if let Some(sock) = arg.get("sock_arg") {
                    let daddr = sock.get("daddr").and_then(Value::as_str);
                    let dport = sock.get("dport").and_then(Value::as_u64);
                    if let (Some(ip), Some(port)) = (daddr, dport) {
                        destinations.push(format!("{ip}:{port}"));
                    }
                }
                if let Some(sock) = arg.get("sockaddr_arg") {
                    let addr = sock.get("addr").and_then(Value::as_str);
                    let port = sock.get("port").and_then(Value::as_u64);
                    if let (Some(ip), Some(port)) = (addr, port) {
                        destinations.push(format!("{ip}:{port}"));
                    }
                }
                for key in INT_ARG_KEYS {
                    if let Some(n) = arg.get(key).and_then(int_value) {
                        int_args.push(n);
                    }
                }
            }
        }
        if let Some(ret) = payload.get("return") {
            for key in INT_ARG_KEYS {
                if let Some(n) = ret.get(key).and_then(int_value) {
                    int_args.push(n);
                }
            }
        }
        let canaries = collect_canaries(
            binary.as_deref(),
            arguments.as_deref(),
            &paths,
            &string_args,
            s(Some(payload), "canary"),
        );
        let synthetic_path = is_synthetic(binary.as_deref(), &paths);
        Some(TelemetryEvent {
            sensor: "tetragon".to_string(),
            kind,
            timestamp,
            function_name,
            policy_name,
            pid,
            binary,
            arguments,
            paths,
            destinations,
            canaries,
            synthetic_path,
            int_args,
            user_ns,
        })
    }

    fn int_value(v: &Value) -> Option<i64> {
        v.as_i64()
            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
    }

    fn reference_parse(content: &str) -> Result<Vec<TelemetryEvent>, String> {
        let mut out = Vec::new();
        for (idx, raw) in content.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let v: Value = serde_json::from_str(line)
                .map_err(|e| format!("invalid JSON on line {} of Tetragon stream: {e}", idx + 1))?;
            out.extend(reference_normalize(&v));
        }
        Ok(out)
    }

    fn fast_parse(content: &str) -> Result<Vec<TelemetryEvent>, String> {
        TetragonSensor.parse_jsonl_str(content)
    }

    /// Tiny deterministic PRNG (xorshift64*) so the differential test needs no extra dependency.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
            &items[(self.next() % items.len() as u64) as usize]
        }
        fn chance(&mut self, pct: u64) -> bool {
            self.next() % 100 < pct
        }
    }

    /// Random JSON value of any type, biased towards values relevant to the parser.
    fn random_value(rng: &mut Rng, depth: u32) -> Value {
        let strings = [
            "45056",
            "-7",
            "18446744073709551615",
            "/usr/bin/ls",
            "tg-exec-modern-abc123",
            "/tmp/tg-io-classic-9f.canary",
            "/memfd:tg_tg-exec-modern-1 (deleted)",
            "--canary tg-net-classic-x1 --role classic",
            "tg-a-b",
            "tg-",
            "plain",
            "ünïcødé tg-x-y-z-ü",
            "",
            "esc\"aped\\\n",
        ];
        match rng.next() % if depth > 2 { 6 } else { 8 } {
            0 => Value::Null,
            1 => Value::Bool(rng.chance(50)),
            2 => Value::from(rng.next() % 70_000),
            3 => Value::from(-((rng.next() % 1000) as i64)),
            4 => Value::from(1.5),
            5 => Value::from(*rng.pick(&strings)),
            6 => Value::Array(
                (0..rng.next() % 3)
                    .map(|_| random_value(rng, depth + 1))
                    .collect(),
            ),
            _ => {
                let keys = ["path", "daddr", "dport", "pid", "x", "string_arg"];
                let mut m = serde_json::Map::new();
                for _ in 0..rng.next() % 4 {
                    m.insert((*rng.pick(&keys)).to_string(), random_value(rng, depth + 1));
                }
                Value::Object(m)
            }
        }
    }

    /// Either a well-typed value (most of the time) or a random one of any type.
    fn maybe(rng: &mut Rng, good: Value) -> Value {
        if rng.chance(75) {
            good
        } else {
            random_value(rng, 1)
        }
    }

    fn random_event_line(rng: &mut Rng) -> String {
        let mut process = serde_json::Map::new();
        let pid = Value::from(rng.next() % 5_000_000_000);
        if rng.chance(90) {
            process.insert("pid".into(), maybe(rng, pid));
        }
        for key in ["binary", "arguments"] {
            if rng.chance(85) {
                let s = random_value(rng, 3);
                let good = Value::from(*rng.pick(&[
                    "/usr/bin/x",
                    "--canary tg-memory-modern-deadbeef",
                    "/memfd:x",
                ]));
                process.insert(key.into(), if s.is_string() { s } else { maybe(rng, good) });
            }
        }
        process.insert("cap".into(), random_value(rng, 0));
        if rng.chance(40) {
            let inum = Value::from(4_026_531_800 + rng.next() % 100);
            let user = serde_json::json!({ "inum": maybe(rng, inum), "is_host": true });
            let ns = serde_json::json!({ "uts": { "inum": 1 }, "user": maybe(rng, user) });
            process.insert("ns".into(), maybe(rng, ns));
        }

        let mut args = Vec::new();
        for _ in 0..rng.next() % 4 {
            let mut arg = serde_json::Map::new();
            match rng.next() % 7 {
                0 => {
                    let s = random_value(rng, 3);
                    arg.insert("string_arg".into(), s);
                }
                1 => {
                    let p = maybe(rng, Value::from("/tmp/tg-io-modern-77.canary"));
                    arg.insert(
                        "file_arg".into(),
                        maybe(rng, serde_json::json!({ "path": p, "flags": "" })),
                    );
                }
                2 => {
                    let d = maybe(rng, Value::from("127.0.0.1"));
                    let port = Value::from(rng.next() % 70_000);
                    let p = maybe(rng, port);
                    arg.insert(
                        "sock_arg".into(),
                        maybe(
                            rng,
                            serde_json::json!({ "daddr": d, "dport": p, "family": "AF_INET" }),
                        ),
                    );
                }
                3 if rng.chance(50) => {
                    let port = Value::from(rng.next() % 70_000);
                    let addr = maybe(rng, Value::from("127.0.0.1"));
                    let port = maybe(rng, port);
                    let sockaddr = serde_json::json!({ "addr": addr, "port": port });
                    arg.insert("sockaddr_arg".into(), maybe(rng, sockaddr));
                }
                3 => {
                    let key = *rng.pick(&INT_ARG_KEYS);
                    let n = Value::from(rng.next() as i64 % 100_000);
                    let v = maybe(rng, n);
                    arg.insert(key.into(), v);
                }
                4 => {
                    arg.insert("int_arg".into(), Value::from(u64::MAX));
                }
                5 => {
                    let p = maybe(rng, Value::from("/opt/tracegap-canary"));
                    let binprm = serde_json::json!({ "path": p, "permission": "-rwxr-xr-x" });
                    arg.insert("linux_binprm_arg".into(), maybe(rng, binprm));
                }
                _ => {
                    arg = match random_value(rng, 0) {
                        Value::Object(m) => m,
                        _ => serde_json::Map::new(),
                    };
                }
            }
            args.push(Value::Object(arg));
        }

        let mut payload = serde_json::Map::new();
        payload.insert("process".into(), maybe(rng, Value::Object(process)));
        payload.insert("parent".into(), random_value(rng, 0));
        for key in ["policy_name", "function_name", "subsys", "event", "canary"] {
            if rng.chance(50) {
                let good =
                    Value::from(*rng.pick(&["sched", "__x64_sys_openat", "tg-io-modern-c1"]));
                payload.insert(key.into(), maybe(rng, good));
            }
        }
        if rng.chance(80) {
            payload.insert("args".into(), maybe(rng, Value::Array(args)));
        }
        if rng.chance(30) {
            let pid = Value::from(rng.next() % 100_000);
            let ret = serde_json::json!({ "int_arg": maybe(rng, pid) });
            payload.insert("return".into(), maybe(rng, ret));
        }

        let mut root = serde_json::Map::new();
        let kinds = [
            "process_exec",
            "process_kprobe",
            "process_tracepoint",
            "process_lsm",
            "process_exit",
            "process_loader",
        ];
        for _ in 0..1 + rng.next() % 2 {
            root.insert(
                (*rng.pick(&kinds)).to_string(),
                maybe(rng, Value::Object(payload.clone())),
            );
        }
        if rng.chance(80) {
            root.insert(
                "time".into(),
                maybe(rng, Value::from("2026-01-01T00:00:00Z")),
            );
        }
        root.insert("node_name".into(), Value::from("n1"));

        let mut line = if rng.chance(3) {
            random_value(rng, 0).to_string()
        } else {
            Value::Object(root).to_string()
        };
        // Inject a duplicate key now and then (last occurrence must win, like `Value`).
        if rng.chance(10) && line.starts_with('{') && line.len() > 2 {
            line.insert_str(1, r#""time":"dup-first","#);
        }
        line
    }

    #[test]
    fn fast_parser_matches_reference_on_randomized_events() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        for _ in 0..20_000 {
            let line = random_event_line(&mut rng);
            assert_eq!(
                fast_parse(&line),
                reference_parse(&line),
                "parser divergence on line: {line}"
            );
        }
    }

    #[test]
    fn fast_parser_matches_reference_on_fixtures() {
        for fixture in [
            "testdata/naive_policy_tetragon.jsonl",
            "testdata/hardened_policy_tetragon.jsonl",
            "testdata/invalid_control_tetragon.jsonl",
        ] {
            let content = std::fs::read_to_string(fixture).expect("read fixture");
            assert_eq!(fast_parse(&content), reference_parse(&content), "{fixture}");
        }
    }

    #[test]
    fn invalid_json_reports_same_line_number() {
        let content = "{\"process_exec\":{}}\n\n# comment\n{\"process_exec\": oops}\n{}\n";
        let fast = fast_parse(content).unwrap_err();
        let reference = reference_parse(content).unwrap_err();
        assert!(
            fast.starts_with("invalid JSON on line 4 of Tetragon stream:"),
            "{fast}"
        );
        assert!(reference.starts_with("invalid JSON on line 4 of Tetragon stream:"));
        assert!(fast_parse("{} trailing").is_err());
        assert!(fast_parse("[1, 2").is_err());
    }

    #[test]
    fn crlf_comments_and_blank_lines_are_tolerated() {
        let content = "# header\r\n\r\n  {\"process_exec\":{\"process\":{\"pid\":7}}}  \r\n";
        let events = fast_parse(content).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].pid, Some(7));
        assert_eq!(events, reference_parse(content).unwrap());
    }

    #[test]
    fn non_object_payloads_and_roots_follow_value_semantics() {
        // A present-but-null payload still yields an (empty) event of that kind.
        let ev = fast_parse(r#"{"process_kprobe":null}"#).unwrap();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].kind, EventKind::Kprobe);
        // Non-object roots and unknown event types are skipped, not errors.
        assert!(
            fast_parse("42\n\"s\"\n[1]\nnull\n{\"process_loader\":{}}")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn binprm_path_return_value_and_dev_fd_binaries_are_extracted() {
        let line = r#"{"process_kprobe":{"process":{"pid":5,"binary":"/dev/fd/3"},"function_name":"__x64_sys_clone","args":[{"linux_binprm_arg":{"path":"/opt/c","permission":"-rwx"}}],"return":{"int_arg":4242}}}"#;
        let ev = fast_parse(line).unwrap();
        assert_eq!(ev[0].paths, vec!["/opt/c"]);
        assert_eq!(ev[0].int_args, vec![4242]);
        assert!(ev[0].synthetic_path);
        assert_eq!(ev, reference_parse(line).unwrap());
    }

    #[test]
    fn numeric_arguments_are_extracted_for_pid_correlation() {
        let line = r#"{"process_kprobe":{"process":{"pid":10},"function_name":"__x64_sys_process_vm_writev","args":[{"int_arg":20103},{"size_arg":64},{"long_arg":-1}]}}"#;
        let ev = fast_parse(line).unwrap();
        assert_eq!(ev[0].int_args, vec![20103, 64, -1]);
        let line = r#"{"process_lsm":{"function_name":"socket_connect","args":[{"sockaddr_arg":{"family":"AF_INET","addr":"127.0.0.1","port":4444}}]}}"#;
        assert_eq!(
            fast_parse(line).unwrap()[0].destinations,
            vec!["127.0.0.1:4444"]
        );
        // Tetragon writes 64-bit values as strings.
        let line = r#"{"process_kprobe":{"args":[{"size_arg":"45056"},{"long_arg":"-2"},{"size_arg":"18446744073709551615"}]}}"#;
        assert_eq!(fast_parse(line).unwrap()[0].int_args, vec![45056, -2]);
    }

    #[test]
    fn large_input_parallel_parse_matches_sequential() {
        let mut rng = Rng(42);
        let mut content = String::new();
        while content.len() < 4 * PARALLEL_THRESHOLD {
            let line = random_event_line(&mut rng);
            // Keep only valid lines so the whole stream parses.
            if reference_parse(&line).is_ok() {
                content.push_str(&line);
                content.push('\n');
            }
        }
        let mut sequential = Vec::new();
        parse_lines(&content, 0, &mut sequential).unwrap();
        assert_eq!(fast_parse(&content).unwrap(), sequential);
        assert_eq!(sequential, reference_parse(&content).unwrap());

        // An error deep in the stream must report the same (global) line number.
        let bad_line_no = content.lines().count() / 2 + 1;
        let mut lines: Vec<&str> = content.lines().collect();
        lines[bad_line_no - 1] = "{not json";
        let broken = lines.join("\n");
        let err = fast_parse(&broken).unwrap_err();
        assert!(
            err.starts_with(&format!("invalid JSON on line {bad_line_no} of")),
            "{err}"
        );
    }

    #[test]
    fn streaming_file_reader_handles_block_boundaries_and_missing_final_newline() {
        let dir = std::env::temp_dir().join(format!("tracegap-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("stream.jsonl");

        let mut rng = Rng(7);
        let mut content = String::new();
        // Slightly more than one block so the reader must carry a partial line across blocks.
        while content.len() < BLOCK_SIZE + 300_000 {
            let line = random_event_line(&mut rng);
            if reference_parse(&line).is_ok() {
                content.push_str(&line);
                content.push('\n');
            }
        }
        content.pop(); // no trailing newline on the last line
        std::fs::write(&path, &content).unwrap();

        let from_file = TetragonSensor.read_jsonl_file(&path).unwrap();
        assert_eq!(from_file, reference_parse(&content).unwrap());

        std::fs::write(&path, b"{\"process_exec\":{}}\n\xff\xfe\n").unwrap();
        let err = TetragonSensor.read_jsonl_file(&path).unwrap_err();
        assert!(err.contains("valid UTF-8"), "{err}");

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
