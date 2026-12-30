//! Incremental parser of directory records.

use std::mem;

use anyhow::{Context, bail, ensure};

use super::name::{self, escape};
use super::{Limits, PREFIX, TAG_END, TAG_ENTER, TAG_FILE, TAG_LEAVE, TreeSink, TreeStats};

/// What the next byte of the stream is.
enum State {
    /// Part of the prefix, after `matched` correct bytes.
    Prefix { matched: usize },
    /// The tag of a record.
    Tag,
    /// The name length of an entry. `low` is its first byte, once known.
    NameLength { kind: Kind, low: Option<u8> },
    /// Part of a name. `TreeDecoder::name` holds the bytes before it.
    Name { kind: Kind, length: usize },
    /// Part of a file size, after `filled` bytes.
    Size { bytes: [u8; 8], filled: usize },
    /// Part of a file body. `remaining` is never zero.
    Body { remaining: u64 },
    /// Nothing. The end record was the last byte.
    End,
}

#[derive(Clone, Copy)]
enum Kind {
    Folder,
    File,
}

/// An open directory.
struct Frame {
    /// The last entry, or empty before the first one. Every valid name is greater than the empty name.
    last: String,
    /// Length of the path in front of a name in this directory, with the separator.
    prefix_bytes: usize,
}

pub struct TreeDecoder<S: TreeSink> {
    sink: S,
    limits: Limits,
    stats: TreeStats,
    /// `None` after an error and after `finish`. Every call fails then.
    state: Option<State>,
    /// The incomplete name. Its capacity is the name limit, and it never grows.
    name: Vec<u8>,
    current: Frame,
    /// The directories around `current`, from the root down. `last` of each is the one that is open.
    parents: Vec<Frame>,
    /// Sum of the capacities of `last` in all frames.
    names_capacity: usize,
}

impl<S: TreeSink> TreeDecoder<S> {
    pub fn new(sink: S, limits: Limits) -> Self {
        TreeDecoder {
            sink,
            limits,
            stats: TreeStats::default(),
            state: Some(State::Prefix { matched: 0 }),
            name: Vec::with_capacity(limits.name_bytes),
            current: Frame {
                last: String::new(),
                prefix_bytes: 0,
            },
            parents: Vec::new(),
            names_capacity: 0,
        }
    }

    /// Takes the next bytes of the stream, split anywhere. After an error every call fails.
    pub fn push(&mut self, mut bytes: &[u8]) -> anyhow::Result<()> {
        let mut state = self.take_state()?;
        while let Some((&byte, rest)) = bytes.split_first() {
            state = match state {
                State::Prefix { matched } => {
                    bytes = rest;
                    prefix_byte(matched, byte)?
                }
                State::Tag => {
                    bytes = rest;
                    self.tag(byte)?
                }
                State::NameLength { kind, low: None } => {
                    bytes = rest;
                    State::NameLength {
                        kind,
                        low: Some(byte),
                    }
                }
                State::NameLength {
                    kind,
                    low: Some(low),
                } => {
                    bytes = rest;
                    self.name_length(kind, u16::from_le_bytes([low, byte]).into())?
                }
                State::Name { kind, length } => {
                    let missing = length - self.name.len();
                    let (part, rest) = bytes.split_at(missing.min(bytes.len()));
                    bytes = rest;
                    self.name.extend_from_slice(part);
                    if self.name.len() == length {
                        self.entry(kind)?
                    } else {
                        State::Name { kind, length }
                    }
                }
                State::Size {
                    bytes: mut size,
                    filled,
                } => {
                    bytes = rest;
                    size[filled] = byte;
                    if filled + 1 == size.len() {
                        self.file(u64::from_le_bytes(size))?
                    } else {
                        State::Size {
                            bytes: size,
                            filled: filled + 1,
                        }
                    }
                }
                State::Body { remaining } => {
                    let length = usize::try_from(remaining)
                        .map_or(bytes.len(), |remaining| remaining.min(bytes.len()));
                    let (data, rest) = bytes.split_at(length);
                    bytes = rest;
                    self.sink.data(data)?;
                    self.body(remaining - length as u64)?
                }
                State::End => bail!("The folder data continues after the end record"),
            };
        }
        self.state = Some(state);
        Ok(())
    }

    /// Call after the authenticated end of the stream. Fails unless the end record was the last byte.
    pub fn finish(&mut self) -> anyhow::Result<TreeStats> {
        match self.take_state()? {
            State::End => {}
            State::Body { remaining } => bail!(
                "The folder data ends inside '{}': {} bytes are missing",
                self.path_of(self.current.last.as_bytes()),
                remaining
            ),
            _ => bail!("The folder data ends without an end record"),
        }
        self.sink.finish()?;
        Ok(self.stats)
    }

    #[cfg(test)]
    pub fn into_sink(self) -> S {
        self.sink
    }

    /// The caller puts the next state back only on success.
    fn take_state(&mut self) -> anyhow::Result<State> {
        self.state
            .take()
            .context("The folder data was already rejected or finished")
    }

    fn tag(&mut self, tag: u8) -> anyhow::Result<State> {
        match tag {
            TAG_ENTER => Ok(State::NameLength {
                kind: Kind::Folder,
                low: None,
            }),
            TAG_FILE => Ok(State::NameLength {
                kind: Kind::File,
                low: None,
            }),
            TAG_LEAVE => {
                let Some(parent) = self.parents.pop() else {
                    bail!("The folder data leaves the top folder");
                };
                let left = mem::replace(&mut self.current, parent);
                self.names_capacity -= left.last.capacity();
                self.sink.leave()?;
                Ok(State::Tag)
            }
            TAG_END => {
                ensure!(
                    self.parents.is_empty(),
                    "The folder data has an end record inside {}",
                    self.place()
                );
                Ok(State::End)
            }
            _ => bail!("Unknown record type {} in {}", tag, self.place()),
        }
    }

    fn name_length(&mut self, kind: Kind, length: usize) -> anyhow::Result<State> {
        ensure!(length > 0, "Empty name in {}", self.place());
        ensure!(
            length <= self.limits.name_bytes,
            "Name of {} bytes in {}: the limit is {}",
            length,
            self.place(),
            self.limits.name_bytes
        );
        self.name.clear();
        Ok(State::Name { kind, length })
    }

    /// Checks the complete name and makes it the last one of the current directory.
    fn entry(&mut self, kind: Kind) -> anyhow::Result<State> {
        let Ok(name) = str::from_utf8(&self.name) else {
            bail!("Name '{}' is not valid UTF-8", self.path_of(&self.name));
        };
        name::check(name).with_context(|| format!("Invalid entry in {}", self.place()))?;

        let last = self.current.last.as_str();
        ensure!(
            name != last,
            "'{}' is stored twice",
            self.path_of(&self.name)
        );
        ensure!(
            name > last,
            "'{}' is out of order: it is stored after '{}'",
            self.path_of(&self.name),
            escape(last.as_bytes())
        );
        ensure!(
            self.stats.files + self.stats.directories < self.limits.entries,
            "More than {} files and folders",
            self.limits.entries
        );
        let path_bytes = self.current.prefix_bytes + name.len();
        ensure!(
            path_bytes <= self.limits.path_bytes,
            "The path of '{}' is {} bytes long: the limit is {}",
            escape(&self.name),
            path_bytes,
            self.limits.path_bytes
        );

        let capacity = self.current.last.capacity();
        self.check_pending(name.len().saturating_sub(capacity))?;
        self.current.last.clear();
        self.current.last.reserve_exact(name.len());
        self.current.last.push_str(name);
        self.names_capacity += self.current.last.capacity() - capacity;

        match kind {
            Kind::Folder => self.enter(path_bytes + 1),
            Kind::File => Ok(State::Size {
                bytes: [0; 8],
                filled: 0,
            }),
        }
    }

    fn enter(&mut self, prefix_bytes: usize) -> anyhow::Result<State> {
        ensure!(
            self.parents.len() < self.limits.depth,
            "Folder '{}' is more than {} levels deep",
            self.path_of(self.current.last.as_bytes()),
            self.limits.depth
        );
        if self.parents.len() == self.parents.capacity() {
            self.check_pending(size_of::<Frame>())?;
            self.parents.reserve_exact(1);
        }
        self.sink.enter(&self.current.last)?;
        self.stats.directories += 1;
        let entered = Frame {
            last: String::new(),
            prefix_bytes,
        };
        self.parents.push(mem::replace(&mut self.current, entered));
        Ok(State::Tag)
    }

    fn file(&mut self, size: u64) -> anyhow::Result<State> {
        self.stats.bytes = self.stats.bytes.checked_add(size).with_context(|| {
            format!(
                "The total size of all files is too large at '{}'",
                self.path_of(self.current.last.as_bytes())
            )
        })?;
        self.stats.files += 1;
        self.sink.file(&self.current.last, size)?;
        self.body(size)
    }

    /// Ends the file if nothing remains.
    fn body(&mut self, remaining: u64) -> anyhow::Result<State> {
        if remaining > 0 {
            return Ok(State::Body { remaining });
        }
        self.sink.end_file()?;
        Ok(State::Tag)
    }

    /// Checks that `extra` more bytes of names and frames fit the limit, before they are allocated.
    fn check_pending(&self, extra: usize) -> anyhow::Result<()> {
        let held = self.names_capacity + self.parents.capacity() * size_of::<Frame>();
        ensure!(
            held + extra <= self.limits.pending_bytes,
            "The names of the open folders need more than {} bytes of memory",
            self.limits.pending_bytes
        );
        Ok(())
    }

    /// The path of the current directory, empty for the root.
    fn folder(&self) -> String {
        let names: Vec<&str> = self.parents.iter().map(|frame| &*frame.last).collect();
        names.join("/")
    }

    /// The current directory, for messages.
    fn place(&self) -> String {
        if self.parents.is_empty() {
            "the top folder".into()
        } else {
            format!("folder '{}'", escape(self.folder().as_bytes()))
        }
    }

    /// The path of a name in the current directory, for messages.
    fn path_of(&self, name: &[u8]) -> String {
        let mut path = self.folder().into_bytes();
        if !path.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(name);
        escape(&path)
    }
}

fn prefix_byte(matched: usize, byte: u8) -> anyhow::Result<State> {
    let version = PREFIX.len() - 1;
    if byte != PREFIX[matched] {
        ensure!(
            matched == version,
            "The folder data does not start with RYPD"
        );
        bail!("Unknown version {byte} of the folder data. Upgrade ryp?");
    }
    Ok(if matched == version {
        State::Tag
    } else {
        State::Prefix {
            matched: matched + 1,
        }
    })
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    use quickcheck::{Arbitrary, Gen, QuickCheck, quickcheck};

    use super::super::{LIMITS, records};
    use super::*;

    #[derive(Clone, Debug, PartialEq)]
    enum Event {
        Enter(String),
        File(String, u64),
        /// All data of a file, no matter in how many calls it came.
        Data(Vec<u8>),
        EndFile,
        Leave,
        Finish,
    }

    /// Records the calls and panics if one of them breaks the contract of `TreeSink`.
    struct Recorder {
        events: Vec<Event>,
        /// The last name of each open directory.
        open: Vec<String>,
        /// Missing bytes of the open file.
        body: Option<u64>,
        calls: usize,
        /// The call that returns an error.
        fail_at: Option<usize>,
    }

    impl Recorder {
        fn new(fail_at: Option<usize>) -> Self {
            Recorder {
                events: Vec::new(),
                open: vec![String::new()],
                body: None,
                calls: 0,
                fail_at,
            }
        }

        fn call(&mut self) -> anyhow::Result<()> {
            assert_ne!(self.events.last(), Some(&Event::Finish));
            assert!(self.fail_at.is_none_or(|fail_at| self.calls < fail_at));
            self.calls += 1;
            ensure!(self.fail_at != Some(self.calls), "sink error");
            Ok(())
        }

        fn name(&mut self, name: &str) {
            assert_eq!(self.body, None);
            name::check(name).unwrap();
            let last = self.open.last_mut().unwrap();
            assert!(name.as_bytes() > last.as_bytes());
            *last = name.into();
        }
    }

    impl TreeSink for Recorder {
        fn enter(&mut self, name: &str) -> anyhow::Result<()> {
            self.call()?;
            self.name(name);
            self.open.push(String::new());
            self.events.push(Event::Enter(name.into()));
            Ok(())
        }
        fn file(&mut self, name: &str, size: u64) -> anyhow::Result<()> {
            self.call()?;
            self.name(name);
            self.body = Some(size);
            self.events.push(Event::File(name.into(), size));
            Ok(())
        }
        fn data(&mut self, data: &[u8]) -> anyhow::Result<()> {
            self.call()?;
            assert!(!data.is_empty());
            let missing = self.body.unwrap().checked_sub(data.len() as u64);
            self.body = Some(missing.unwrap());
            if let Some(Event::Data(all)) = self.events.last_mut() {
                all.extend_from_slice(data);
            } else {
                self.events.push(Event::Data(data.into()));
            }
            Ok(())
        }
        fn end_file(&mut self) -> anyhow::Result<()> {
            self.call()?;
            assert_eq!(self.body.take(), Some(0));
            self.events.push(Event::EndFile);
            Ok(())
        }
        fn leave(&mut self) -> anyhow::Result<()> {
            self.call()?;
            assert_eq!(self.body, None);
            self.open.pop();
            assert!(!self.open.is_empty());
            self.events.push(Event::Leave);
            Ok(())
        }
        fn finish(&mut self) -> anyhow::Result<()> {
            self.call()?;
            assert_eq!((self.body, self.open.len()), (None, 1));
            self.events.push(Event::Finish);
            Ok(())
        }
    }

    /// Everything a caller can observe. It must not depend on how the stream was split.
    #[derive(Debug, PartialEq)]
    struct Outcome {
        result: Result<TreeStats, String>,
        events: Vec<Event>,
    }

    impl Outcome {
        fn error(&self) -> &str {
            self.result.as_ref().unwrap_err()
        }
    }

    fn run<'a>(
        sink: Recorder,
        limits: Limits,
        chunks: impl IntoIterator<Item = &'a [u8]>,
    ) -> (Outcome, Recorder) {
        let mut decoder = TreeDecoder::new(sink, limits);
        let result = chunks
            .into_iter()
            .try_for_each(|chunk| decoder.push(chunk))
            .and_then(|()| decoder.finish())
            .map_err(|error| format!("{error:#}"));

        assert!(decoder.push(&[]).is_err());
        assert!(decoder.push(&[TAG_END]).is_err());
        assert!(decoder.finish().is_err());

        let mut sink = decoder.into_sink();
        let events = mem::take(&mut sink.events);
        assert_eq!(events.last() == Some(&Event::Finish), result.is_ok());
        (Outcome { result, events }, sink)
    }

    fn decode_with(limits: Limits, bytes: &[u8]) -> Outcome {
        let whole = run(Recorder::new(None), limits, [bytes]).0;
        let single = run(Recorder::new(None), limits, bytes.chunks(1)).0;
        assert_eq!(whole, single);
        whole
    }

    fn decode(bytes: &[u8]) -> Outcome {
        decode_with(LIMITS, bytes)
    }

    /// A complete stream with the records that `build` adds.
    fn stream(build: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut bytes = Vec::new();
        records::prefix(&mut bytes);
        build(&mut bytes);
        records::end(&mut bytes);
        bytes
    }

    #[derive(Clone, Debug)]
    enum Node {
        File(Vec<u8>),
        Folder(Tree),
    }

    /// The order of the map is the order of the archive.
    #[derive(Clone, Debug)]
    struct Tree(BTreeMap<String, Node>);

    fn file(body: &[u8]) -> Node {
        Node::File(body.into())
    }

    fn folder<const N: usize>(entries: [(&str, Node); N]) -> Node {
        Node::Folder(tree(entries))
    }

    fn tree<const N: usize>(entries: [(&str, Node); N]) -> Tree {
        Tree(entries.map(|(name, node)| (name.into(), node)).into())
    }

    impl Tree {
        fn encode(&self) -> Vec<u8> {
            stream(|out| self.add_records(out))
        }

        fn add_records(&self, out: &mut Vec<u8>) {
            for (name, node) in &self.0 {
                match node {
                    Node::File(body) => {
                        records::file_header(out, name, body.len() as u64);
                        out.extend_from_slice(body);
                    }
                    Node::Folder(tree) => {
                        records::enter(out, name);
                        tree.add_records(out);
                        records::leave(out);
                    }
                }
            }
        }

        fn outcome(&self) -> Outcome {
            let mut stats = TreeStats::default();
            let mut events = Vec::new();
            self.add_events(&mut stats, &mut events);
            events.push(Event::Finish);
            Outcome {
                result: Ok(stats),
                events,
            }
        }

        fn add_events(&self, stats: &mut TreeStats, events: &mut Vec<Event>) {
            for (name, node) in &self.0 {
                match node {
                    Node::File(body) => {
                        let size = body.len() as u64;
                        stats.files += 1;
                        stats.bytes += size;
                        events.push(Event::File(name.clone(), size));
                        if !body.is_empty() {
                            events.push(Event::Data(body.clone()));
                        }
                        events.push(Event::EndFile);
                    }
                    Node::Folder(tree) => {
                        stats.directories += 1;
                        events.push(Event::Enter(name.clone()));
                        tree.add_events(stats, events);
                        events.push(Event::Leave);
                    }
                }
            }
        }
    }

    fn vectors() -> BTreeMap<String, Vec<u8>> {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/directory_vectors");
        std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "hex"))
            .map(|path| {
                let text = std::fs::read_to_string(&path).unwrap();
                let name = path.file_stem().unwrap().to_str().unwrap();
                (name.into(), parse_hex(&text))
            })
            .collect()
    }

    fn parse_hex(text: &str) -> Vec<u8> {
        let digits: Vec<u32> = text
            .lines()
            .filter(|line| !line.starts_with('#'))
            .flat_map(str::chars)
            .filter(|c| !c.is_whitespace())
            .map(|c| c.to_digit(16).expect("a hex digit"))
            .collect();
        let (pairs, rest) = digits.as_chunks::<2>();
        assert!(rest.is_empty(), "odd number of hex digits");
        pairs
            .iter()
            .map(|[high, low]| (high * 16 + low) as u8)
            .collect()
    }

    fn valid_vectors() -> BTreeMap<&'static str, Tree> {
        BTreeMap::from([
            ("empty-root", tree([])),
            ("one-empty-file", tree([("a", file(b""))])),
            (
                "project-files",
                tree([
                    (".note", file(b"abc")),
                    ("Empty", folder([])),
                    ("People", folder([("A", file(b""))])),
                ]),
            ),
            (
                "empty-folders",
                tree([
                    ("a", folder([])),
                    ("b", folder([("c", folder([])), ("d", folder([]))])),
                ]),
            ),
            (
                "nested-folders",
                tree([
                    (
                        "a",
                        folder([
                            (
                                "b",
                                folder([
                                    ("c", folder([("deep.txt", file(b"hi\n"))])),
                                    ("z", file(b"1")),
                                ]),
                            ),
                            ("z", file(b"2")),
                        ]),
                    ),
                    ("z", file(b"3")),
                ]),
            ),
            (
                "order-across-kinds",
                tree([
                    ("B", folder([])),
                    ("a", folder([])),
                    ("a b", file(b"")),
                    ("a-b", folder([])),
                    ("a.txt", file(b"")),
                    ("ab", folder([])),
                    ("b", file(b"")),
                ]),
            ),
            (
                "unicode-names",
                tree([
                    ("cafe\u{301}", file(b"")),
                    ("caf\u{e9}", file(b"")),
                    (
                        "日本語",
                        folder([("\u{ff5e}.txt", file(b"")), ("😀", file(b""))]),
                    ),
                ]),
            ),
            (
                "file-bodies",
                tree([
                    ("a", file(&[0, 3, 0])),
                    ("b", file(b"RYPD\x01\x00")),
                    ("c", file(b"\n")),
                ]),
            ),
            (
                "unusual-names",
                tree([
                    (" a", file(b"")),
                    ("...a", file(b"")),
                    (".con", file(b"")),
                    ("COM10", file(b"")),
                    ("CON-1", file(b"")),
                    ("NULL", file(b"")),
                    ("a.nul", file(b"")),
                    ("com", file(b"")),
                ]),
            ),
        ])
    }

    const BAD_VECTORS: &[(&str, &str)] = &[
        ("bad-empty-stream", "ends without an end record"),
        ("bad-magic", "does not start with RYPD"),
        ("bad-version", "Unknown version 2"),
        ("bad-unknown-tag", "Unknown record type 4 in the top folder"),
        ("bad-name-empty", "Empty name in the top folder"),
        ("bad-name-dot", "'.': it refers to a folder"),
        ("bad-name-dot-dot", "'..': it refers to a folder"),
        ("bad-name-slash", "'../a': it contains a slash"),
        ("bad-name-backslash", "'a\\b': it contains a slash"),
        ("bad-name-nul", "'a\\u{0}b': it contains a control"),
        ("bad-name-control", "'a\\u{1b}b': it contains a control"),
        ("bad-name-delete", "'a\\u{7f}b': it contains a control"),
        ("bad-name-c1-control", "'a\\u{85}b': it contains a control"),
        ("bad-name-colon", "'C:': it contains one of"),
        ("bad-name-wildcard", "'*': it contains one of"),
        ("bad-name-trailing-space", "'a ': it ends with"),
        ("bad-name-trailing-dot", "'a.': it ends with"),
        ("bad-name-device", "'nul.txt': it is reserved"),
        ("bad-name-device-superscript", "'COM¹': it is reserved"),
        ("bad-name-not-utf8", "'d/a\\xff' is not valid UTF-8"),
        ("bad-name-overlong-utf8", "'\\xc0\\xaf' is not valid UTF-8"),
        ("bad-name-surrogate", "is not valid UTF-8"),
        ("bad-name-too-long", "Name of 1025 bytes"),
        ("bad-duplicate-file", "'d/a' is stored twice"),
        ("bad-duplicate-across-kinds", "'a' is stored twice"),
        ("bad-order", "'a' is out of order: it is stored after 'b'"),
        ("bad-order-across-kinds", "'a' is out of order"),
        ("bad-order-utf16", "'\u{ff5e}' is out of order"),
        ("bad-too-deep", "is more than 256 levels deep"),
        ("bad-size-overflow", "too large at 'b'"),
        ("bad-leave-at-root", "leaves the top folder"),
        ("bad-end-inside-folder", "end record inside folder 'a'"),
        ("bad-second-end", "continues after the end record"),
        ("bad-trailing-data", "continues after the end record"),
        ("bad-truncated-prefix", "ends without an end record"),
        ("bad-truncated-name", "ends without an end record"),
        ("bad-truncated-size", "ends without an end record"),
        ("bad-truncated-body", "ends inside 'a': 2 bytes are missing"),
        ("bad-missing-end", "ends without an end record"),
    ];

    #[test]
    fn every_vector_has_an_expected_result() {
        let expected: BTreeSet<String> = valid_vectors()
            .into_keys()
            .chain(BAD_VECTORS.iter().map(|(name, _)| *name))
            .map(String::from)
            .collect();
        assert_eq!(vectors().into_keys().collect::<BTreeSet<_>>(), expected);
    }

    #[test]
    fn valid_vectors_decode_and_encode() {
        let vectors = vectors();
        for (name, tree) in valid_vectors() {
            assert_eq!(decode(&vectors[name]), tree.outcome(), "{name}");
            assert_eq!(tree.encode(), vectors[name], "{name}");
        }
    }

    #[test]
    fn bad_vectors_fail_for_the_expected_reason() {
        let vectors = vectors();
        for (name, reason) in BAD_VECTORS {
            let outcome = decode(&vectors[*name]);
            assert!(outcome.error().contains(reason), "{name}: {outcome:?}");
        }
    }

    #[test]
    fn vectors_decode_the_same_at_every_split() {
        for (name, bytes) in vectors() {
            let whole = decode(&bytes);
            for at in 0..=bytes.len() {
                let (start, end) = bytes.split_at(at);
                let split = run(Recorder::new(None), LIMITS, [start, &[], end]).0;
                assert_eq!(split, whole, "{name} split at {at}");
            }
        }
    }

    #[test]
    fn every_truncation_of_a_valid_vector_fails() {
        let vectors = vectors();
        for name in valid_vectors().into_keys() {
            let bytes = &vectors[name];
            for length in 0..bytes.len() {
                let outcome = decode(&bytes[..length]);
                assert!(
                    outcome.error().starts_with("The folder data ends"),
                    "{name} cut at {length}: {outcome:?}"
                );
            }
        }
    }

    #[test]
    fn every_unknown_tag_is_rejected() {
        for tag in TAG_LEAVE + 1..=u8::MAX {
            let outcome = decode(&stream(|out| out.push(tag)));
            assert!(outcome.error().contains(&format!("record type {tag} ")));
        }
    }

    /// The error must not wait for bytes that a hostile stream would have to send.
    #[test]
    fn a_long_name_fails_at_its_length() {
        let mut decoder = TreeDecoder::new(Recorder::new(None), LIMITS);
        decoder.push(PREFIX).unwrap();
        decoder.push(&[TAG_FILE, 0x01]).unwrap();
        assert!(decoder.push(&[0x04]).is_err());
    }

    #[test]
    fn the_largest_file_size_needs_no_memory() {
        let mut bytes = PREFIX.to_vec();
        records::file_header(&mut bytes, "a", u64::MAX);
        bytes.push(7);
        let outcome = decode(&bytes);
        assert!(outcome.error().contains(&(u64::MAX - 1).to_string()));
        assert_eq!(outcome.events[1], Event::Data(vec![7]));
    }

    #[test]
    fn name_limit() {
        let limits = Limits {
            name_bytes: 3,
            ..LIMITS
        };
        assert!(
            decode_with(limits, &tree([("abc", file(b""))]).encode())
                .result
                .is_ok()
        );
        let outcome = decode_with(limits, &tree([("abcd", file(b""))]).encode());
        assert!(outcome.error().contains("Name of 4 bytes"));
        assert!(
            decode(&tree([(&*"a".repeat(1024), file(b""))]).encode())
                .result
                .is_ok()
        );
    }

    #[test]
    fn depth_limit() {
        let nested = |levels| {
            stream(|out| {
                (0..levels).for_each(|_| records::enter(out, "a"));
                (0..levels).for_each(|_| records::leave(out));
            })
        };
        for depth in [0, 1, 256] {
            let limits = Limits { depth, ..LIMITS };
            assert!(decode_with(limits, &nested(depth)).result.is_ok());
            let outcome = decode_with(limits, &nested(depth + 1));
            assert!(outcome.error().contains("levels deep"), "{outcome:?}");
        }
    }

    #[test]
    fn path_limit() {
        let limits = Limits {
            path_bytes: 6,
            ..LIMITS
        };
        let fits = tree([("ab", folder([("cde", file(b""))])), ("abcdef", file(b""))]);
        assert_eq!(decode_with(limits, &fits.encode()), fits.outcome());
        for tree in [
            tree([("ab", folder([("cdef", file(b""))]))]),
            tree([("ab", folder([("cdef", folder([]))]))]),
            tree([("abcdefg", file(b""))]),
        ] {
            let outcome = decode_with(limits, &tree.encode());
            assert!(outcome.error().contains("7 bytes long"), "{outcome:?}");
        }
    }

    #[test]
    fn entry_limit() {
        let limits = Limits {
            entries: 3,
            ..LIMITS
        };
        let inner = || folder([("b", file(b""))]);
        let fits = tree([("a", inner()), ("c", file(b""))]);
        assert_eq!(decode_with(limits, &fits.encode()), fits.outcome());
        for extra in [file(b""), folder([])] {
            let tree = tree([("a", inner()), ("c", file(b"")), ("d", extra)]);
            let outcome = decode_with(limits, &tree.encode());
            assert!(outcome.error().contains("More than 3"), "{outcome:?}");
        }
    }

    #[test]
    fn memory_limit_counts_open_folders_only() {
        let long = "x".repeat(100);
        let with_file = || folder([(&*long, file(b""))]);
        let tree = tree([("a", with_file()), ("b", with_file()), ("c", with_file())]);
        let needed = 1 + long.len() + size_of::<Frame>();
        let limits = |pending_bytes| Limits {
            pending_bytes,
            ..LIMITS
        };
        assert_eq!(decode_with(limits(needed), &tree.encode()), tree.outcome());
        for pending_bytes in [0, 1, needed - 1] {
            let outcome = decode_with(limits(pending_bytes), &tree.encode());
            assert!(outcome.error().contains("of memory"), "{outcome:?}");
        }
    }

    #[test]
    fn a_sink_error_stops_the_decoder() {
        let bytes = &vectors()["project-files"];
        let calls = run(Recorder::new(None), LIMITS, [&**bytes]).1.calls;
        assert_eq!(calls, 10);
        for fail_at in 1..=calls {
            let (outcome, sink) = run(Recorder::new(Some(fail_at)), LIMITS, [&**bytes]);
            assert_eq!(outcome.error(), "sink error");
            assert_eq!(sink.calls, fail_at);
        }
    }

    impl Arbitrary for Tree {
        fn arbitrary(g: &mut Gen) -> Tree {
            arbitrary_tree(g, 4)
        }
    }

    fn arbitrary_tree(g: &mut Gen, levels: usize) -> Tree {
        let entries = usize::arbitrary(g) % 6;
        let entry = |_| {
            let node = if levels > 0 && bool::arbitrary(g) {
                Node::Folder(arbitrary_tree(g, levels - 1))
            } else {
                Node::File(Vec::arbitrary(g))
            };
            (arbitrary_name(g), node)
        };
        Tree((0..entries).map(entry).collect())
    }

    fn arbitrary_name(g: &mut Gen) -> String {
        let alphabet = [
            'a', 'b', 'B', '-', '.', ' ', 'é', '\u{301}', '日', '\u{ff5e}', '😀',
        ];
        let length = 1 + usize::arbitrary(g) % 6;
        let mut name: String = (0..length).map(|_| *g.choose(&alphabet).unwrap()).collect();
        if name.ends_with([' ', '.']) {
            name.push('x');
        }
        name
    }

    /// Records in any order, with names and lengths that are often wrong.
    #[derive(Clone, Debug)]
    struct Records(Vec<u8>);

    impl Arbitrary for Records {
        fn arbitrary(g: &mut Gen) -> Records {
            let mut out = PREFIX.to_vec();
            for _ in 0..usize::arbitrary(g) % 12 {
                let name = *g
                    .choose(&["a", "b", "c", "d", "e", "é", "日", "..", "CON", ""])
                    .unwrap();
                match u8::arbitrary(g) % 16 {
                    0..5 => records::enter(&mut out, name),
                    5..10 => {
                        let body = *g.choose(&[&b""[..], b"\0", b"\x03\x03"]).unwrap();
                        let wrong = u64::from(u8::arbitrary(g) % 16 == 0);
                        records::file_header(&mut out, name, body.len() as u64 + wrong);
                        out.extend_from_slice(body);
                    }
                    10..14 => records::leave(&mut out),
                    14 => records::end(&mut out),
                    _ => out.push(u8::arbitrary(g)),
                }
            }
            if bool::arbitrary(g) {
                records::end(&mut out);
            }
            Records(out)
        }
    }

    /// Decodes in chunks of the given sizes and the rest at once.
    fn decode_chunks(bytes: &[u8], sizes: &[u8]) -> Outcome {
        let mut rest = bytes;
        let mut chunks = Vec::new();
        for &size in sizes {
            let (chunk, tail) = rest.split_at(rest.len().min(size.into()));
            chunks.push(chunk);
            rest = tail;
        }
        chunks.push(rest);
        run(Recorder::new(None), LIMITS, chunks).0
    }

    /// Any input gives the same outcome for every split. A tree that is accepted has exactly one
    /// encoding.
    fn check_any_input(bytes: &[u8], sizes: &[u8]) {
        let outcome = decode(bytes);
        assert_eq!(decode_chunks(bytes, sizes), outcome);
        if outcome.result.is_ok() {
            let mut encoded = PREFIX.to_vec();
            for event in &outcome.events {
                match event {
                    Event::Enter(name) => records::enter(&mut encoded, name),
                    Event::File(name, size) => records::file_header(&mut encoded, name, *size),
                    Event::Data(data) => encoded.extend_from_slice(data),
                    Event::EndFile => {}
                    Event::Leave => records::leave(&mut encoded),
                    Event::Finish => records::end(&mut encoded),
                }
            }
            assert_eq!(encoded, bytes);
        }
    }

    quickcheck! {
        fn generated_trees_round_trip(tree: Tree, sizes: Vec<u8>) -> bool {
            decode_chunks(&tree.encode(), &sizes) == tree.outcome()
        }

        fn random_bytes_are_handled(bytes: Vec<u8>, sizes: Vec<u8>) -> () {
            check_any_input(&bytes, &sizes);
            check_any_input(&[PREFIX, &bytes[..]].concat(), &sizes);
        }
    }

    #[test]
    fn mutated_trees_are_handled() {
        fn property(tree: Tree, changes: Vec<(usize, u8)>, sizes: Vec<u8>) {
            let mut bytes = tree.encode();
            for (at, value) in changes.into_iter().take(3) {
                let at = at % bytes.len();
                bytes[at] = value;
            }
            check_any_input(&bytes, &sizes);
        }
        QuickCheck::new()
            .tests(1000)
            .quickcheck(property as fn(Tree, Vec<(usize, u8)>, Vec<u8>));
    }

    #[test]
    fn records_in_any_order_are_handled() {
        fn property(records: Records, sizes: Vec<u8>) {
            check_any_input(&records.0, &sizes);
        }
        QuickCheck::new()
            .tests(5000)
            .quickcheck(property as fn(Records, Vec<u8>));
    }
}
