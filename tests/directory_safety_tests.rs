//! Directories that ryp must refuse, and jobs that fail in the middle. Whatever happens, there is no
//! partial output, no stage is left, and everything that existed before is still the same.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use util::{assert_clean_failure, assert_success, stderr_text};

mod util;

#[derive(PartialEq)]
enum Entry {
    Directory,
    File(Vec<u8>),
    Link(PathBuf),
    /// A special file, or something that this user cannot read.
    Other,
}

/// Paths relative to a root, and what is there.
type Tree = BTreeMap<PathBuf, Entry>;

fn tree(root: &Path) -> Tree {
    fn visit(root: &Path, path: &Path, tree: &mut Tree) {
        let Ok(entries) = fs::read_dir(path) else {
            return;
        };
        for entry in entries {
            let path = entry.unwrap().path();
            let entry = match fs::symlink_metadata(&path).map(|metadata| metadata.file_type()) {
                Ok(kind) if kind.is_symlink() => Entry::Link(fs::read_link(&path).unwrap()),
                Ok(kind) if kind.is_dir() => {
                    visit(root, &path, tree);
                    Entry::Directory
                }
                Ok(kind) if kind.is_file() => fs::read(&path).map_or(Entry::Other, Entry::File),
                _ => Entry::Other,
            };
            tree.insert(path.strip_prefix(root).unwrap().to_owned(), entry);
        }
    }
    let mut tree = Tree::new();
    visit(root, root, &mut tree);
    tree
}

/// Names only the paths that differ, because the contents can be large.
#[track_caller]
fn assert_same(before: &Tree, after: &Tree, case: &str) {
    let changed: Vec<_> = before
        .keys()
        .chain(after.keys())
        .filter(|path| before.get(*path) != after.get(*path))
        .collect();
    assert!(changed.is_empty(), "{case}: these changed: {changed:?}");
}

/// Everything happens in `work`. Nothing may ever change in `outside`, which every test checks at its
/// end.
struct Place {
    temp: tempfile::TempDir,
    work: PathBuf,
    outside: Tree,
}

impl Place {
    fn new() -> Place {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path().join("work");
        let outside = temp.path().join("outside");
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(outside.join("folder")).unwrap();
        fs::write(outside.join("sentinel"), "untouched").unwrap();
        fs::write(outside.join("folder/inner"), "untouched too").unwrap();
        util::symmetric_key_file(temp.path(), "key", 801).unwrap();
        Place {
            outside: tree(&outside),
            temp,
            work,
        }
    }

    /// Writes a file in `work` and creates the directories around it.
    fn write(&self, path: &str, content: impl AsRef<[u8]>) {
        let path = self.work.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn outside(&self) -> PathBuf {
        self.temp.path().join("outside")
    }

    /// Works in `work`. Without the variable for the workers the default applies.
    fn ryp(&self, args: &[&str]) -> Command {
        let mut command = util::main_cmd(["--symmetric-key"]);
        command
            .arg(self.temp.path().join("key"))
            .args(args)
            .env_remove("RYP_TREE_WORKERS")
            .current_dir(&self.work);
        command
    }

    fn succeed(&self, args: &[&str]) {
        assert_success(&start(&mut self.ryp(args)).finish());
    }

    /// The command fails with this message and changes nothing.
    #[track_caller]
    fn refuse(&self, command: &mut Command, message: &str) {
        let before = tree(self.temp.path());
        let output = start(command).finish();
        assert_refused(&output, message, &format!("{command:?}"));
        assert_same(&before, &tree(self.temp.path()), &format!("{command:?}"));
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(&self.work)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// What is in `work`, except for unfinished output.
    fn without_stage(&self) -> Tree {
        let mut tree = tree(&self.work);
        tree.retain(|path, _| !is_stage(&path.to_string_lossy()));
        tree
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        if !thread::panicking() {
            assert_same(&self.outside, &tree(&self.outside()), "outside");
        }
    }
}

fn is_stage(name: &str) -> bool {
    name.starts_with(".ryp-")
}

#[track_caller]
fn assert_refused(output: &Output, message: &str, case: &str) {
    assert!(!output.status.success(), "{case}: it succeeded");
    assert_clean_failure(output);
    let stderr = stderr_text(output);
    assert!(stderr.contains(message), "{case}: {stderr}");
}

/// A program that cannot outlive the test, even if it hangs or the test fails.
struct Running(Option<Child>);

fn start(command: &mut Command) -> Running {
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    Running(Some(child))
}

impl Running {
    fn has_ended(&mut self) -> bool {
        self.0.as_mut().unwrap().try_wait().unwrap().is_some()
    }

    /// The messages of ryp always fit into the pipes.
    fn finish(mut self) -> Output {
        let start = Instant::now();
        while !self.has_ended() {
            assert!(start.elapsed() < Duration::from_secs(60), "ryp hangs");
            thread::sleep(Duration::from_millis(1));
        }
        self.0.take().unwrap().wait_with_output().unwrap()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            child.kill().ok();
            child.wait().ok();
        }
    }
}

/// Creates a link. Windows only lets some users do that.
#[must_use]
fn link(target: impl AsRef<Path>, path: &Path, to_directory: bool) -> bool {
    #[cfg(unix)]
    let result = {
        let _ = to_directory;
        std::os::unix::fs::symlink(target, path)
    };
    #[cfg(windows)]
    let result = {
        // The system does not follow a link with the other separator.
        let target = target.as_ref().to_str().unwrap().replace('/', "\\");
        if to_directory {
            std::os::windows::fs::symlink_dir(target, path)
        } else {
            std::os::windows::fs::symlink_file(target, path)
        }
    };
    match result {
        Ok(()) => true,
        Err(error) if cfg!(windows) => {
            eprintln!("skipped: this user cannot create links: {error}");
            false
        }
        Err(error) => panic!("{error}"),
    }
}

#[test]
fn links_in_a_directory_are_refused() {
    let place = Place::new();
    place.write("Tree/a", "a");
    place.write("Tree/sub/z", "z");
    for (target, to_directory) in [
        (Path::new("a"), false),
        (Path::new("sub"), true),
        (Path::new("missing"), false),
        (Path::new(".."), true),
        (Path::new("."), true),
        (Path::new("link"), false),
        (&place.outside().join("sentinel"), false),
        (&place.outside().join("folder"), true),
    ] {
        for at in ["Tree/link", "Tree/sub/link"] {
            let at = place.work.join(at);
            if !link(target, &at, to_directory) {
                return;
            }
            for args in [&["Tree"][..], &["-f", "Tree"]] {
                for workers in ["0", "2"] {
                    let mut command = place.ryp(args);
                    place.refuse(command.env("RYP_TREE_WORKERS", workers), "is a link");
                }
            }
            // Windows deletes a link to a directory like a directory.
            fs::remove_file(&at)
                .or_else(|_| fs::remove_dir(&at))
                .unwrap();
        }
    }
}

#[test]
fn a_link_is_never_the_root() {
    let place = Place::new();
    place.write("Tree/a", "a");
    if !link("Tree", &place.work.join("inside"), true)
        || !link(
            place.outside().join("folder"),
            &place.work.join("away"),
            true,
        )
    {
        return;
    }
    for input in ["inside", "inside/", "inside/.", "away", "away/"] {
        for args in [&[input][..], &["-f", input], &["-o", "x.ryp", input]] {
            place.refuse(&mut place.ryp(args), "link to a folder");
        }
    }
}

#[cfg(windows)]
#[test]
fn junctions_are_refused() {
    let place = Place::new();
    place.write("Tree/a", "a");
    for (at, message) in [
        ("Tree\\junction", "is a link"),
        ("junction", "link to a folder"),
    ] {
        let status = Command::new("cmd")
            .args(["/c", "mklink", "/J", at])
            .arg(place.outside().join("folder"))
            .current_dir(&place.work)
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        let input = if at == "junction" { at } else { "Tree" };
        place.refuse(&mut place.ryp(&[input]), message);
        place.refuse(&mut place.ryp(&["-f", input]), message);
        fs::remove_dir(place.work.join(at)).unwrap();
    }
}

#[test]
fn hard_links_become_independent_files() {
    let place = Place::new();
    place.write("Tree/a", "same");
    fs::create_dir(place.work.join("Tree/sub")).unwrap();
    fs::hard_link(place.work.join("Tree/a"), place.work.join("Tree/b")).unwrap();
    fs::hard_link(place.work.join("Tree/a"), place.work.join("Tree/sub/c")).unwrap();
    fs::hard_link(place.outside().join("sentinel"), place.work.join("Tree/d")).unwrap();
    place.succeed(&["Tree"]);
    place.succeed(&["-d", "-o", "Restored", "Tree.ryp"]);

    let restored = place.work.join("Restored");
    let expected = tree(&place.work.join("Tree"));
    assert_same(&expected, &tree(&restored), "restored");
    fs::write(restored.join("a"), "changed").unwrap();
    fs::write(restored.join("d"), "changed").unwrap();
    assert_eq!(fs::read(restored.join("b")).unwrap(), b"same");
    assert_eq!(fs::read(restored.join("sub/c")).unwrap(), b"same");
    assert_same(&expected, &tree(&place.work.join("Tree")), "source");
}

#[test]
fn an_output_inside_the_source_is_refused() {
    let place = Place::new();
    place.write("Tree/a", "a");
    place.write("Tree/sub/z", "z");
    let message = "inside the folder";
    for output in [
        "Tree/x.ryp",
        "Tree/sub/x.ryp",
        "./Tree/sub/../x.ryp",
        "Tree/../Tree/x.ryp",
    ] {
        for args in [&["-o", output, "Tree"][..], &["-f", "-o", output, "Tree/"]] {
            place.refuse(&mut place.ryp(args), message);
        }
    }
    for (directory, input) in [("Tree", "."), ("Tree", "../Tree"), ("Tree/sub", "..")] {
        let mut command = place.ryp(&["-o", "x.ryp", input]);
        place.refuse(command.current_dir(place.work.join(directory)), message);
    }

    if !link("Tree", &place.work.join("alias"), true)
        || !link("Tree/sub", &place.work.join("deep"), true)
        || !link(".", &place.work.join("here"), true)
    {
        return;
    }
    for args in [
        ["-o", "alias/x.ryp", "Tree"],
        ["-o", "deep/x.ryp", "Tree"],
        ["-o", "here/Tree/x.ryp", "Tree"],
        ["-o", "Tree/x.ryp", "here/Tree"],
    ] {
        place.refuse(&mut place.ryp(&args), message);
    }
}

#[test]
fn inputs_with_the_same_output_are_refused() {
    let place = Place::new();
    place.write("Tree/a", "a");
    place.write("other.txt", "other");
    let same = "have the same output";
    for inputs in [["Tree", "Tree"], ["Tree", "./Tree/"], ["Tree/.", "Tree"]] {
        place.refuse(&mut place.ryp(&inputs), same);
    }

    place.succeed(&["Tree"]);
    fs::copy(place.work.join("Tree.ryp"), place.work.join("Tree.rypt")).unwrap();
    fs::rename(place.work.join("Tree"), place.work.join("Original")).unwrap();
    place.refuse(&mut place.ryp(&["-d", "Tree.ryp", "Tree.rypt"]), same);

    // The third input is not part of the conflict.
    let before = tree(&place.work);
    let output = start(&mut place.ryp(&["Original", "other.txt", "Original/"])).finish();
    assert_refused(&output, same, "with a good input");
    place.succeed(&["-d", "-o", "other", "other.txt.ryp"]);
    assert_eq!(fs::read(place.work.join("other")).unwrap(), b"other");
    fs::remove_file(place.work.join("other")).unwrap();
    fs::remove_file(place.work.join("other.txt.ryp")).unwrap();
    assert_same(&before, &tree(&place.work), "with a good input");
}

#[test]
fn an_input_inside_another_one_is_refused() {
    let place = Place::new();
    place.write("Tree/a", "a");
    place.write("Tree/sub/deep/z", "z");
    for inner in ["Tree/a", "Tree/sub", "Tree/sub/deep/", "Tree/sub/deep/z"] {
        for inputs in [["Tree", inner], [inner, "Tree"]] {
            place.refuse(&mut place.ryp(&inputs), "which is also an input");
        }
    }
    if link("Tree/sub", &place.work.join("alias"), true) {
        let inputs = ["Tree", "alias/deep"];
        place.refuse(&mut place.ryp(&inputs), "which is also an input");
    }
}

#[test]
fn whatever_has_the_name_of_an_output_stays() {
    let place = Place::new();
    place.write("Tree/a", "a");
    place.succeed(&["-o", "Archive.ryp", "Tree"]);
    for name in ["Tree.ryp", "Archive"] {
        let taken = place.work.join(name);
        let check = |case: &str| {
            let args: [&[&str]; 2] = match name {
                "Tree.ryp" => [&["Tree"], &["-o", name, "Tree"]],
                _ => [&["-d", "Archive.ryp"], &["-d", "-o", name, "Archive.ryp"]],
            };
            for args in args {
                for force in [&[][..], &["-f"]] {
                    let mut command = place.ryp(args);
                    println!("{case}");
                    place.refuse(command.args(force), name);
                }
            }
        };

        fs::write(&taken, "old content").unwrap();
        check("a file");
        fs::remove_file(&taken).unwrap();
        fs::create_dir(&taken).unwrap();
        check("an empty directory");
        fs::write(taken.join("old"), "old content").unwrap();
        check("a directory");
        fs::remove_dir_all(&taken).unwrap();

        for (target, to_directory) in [("folder", true), ("sentinel", false), ("missing", false)] {
            if !link(place.outside().join(target), &taken, to_directory) {
                return;
            }
            check(target);
            fs::remove_file(&taken)
                .or_else(|_| fs::remove_dir(&taken))
                .unwrap();
        }
    }
}

#[test]
fn processes_that_restore_to_the_same_name_do_not_mix() {
    let place = Place::new();
    for i in 0..40 {
        place.write(&format!("Tree/{}/{i:02}", i % 4), vec![i; 3000]);
    }
    place.succeed(&["Tree"]);
    let expected = tree(&place.work.join("Tree"));
    for round in 0..8 {
        let mut commands: Vec<_> = (0..4)
            .map(|_| place.ryp(&["-d", "-o", "Restored", "Tree.ryp"]))
            .collect();
        let running: Vec<_> = commands.iter_mut().map(start).collect();
        let outputs: Vec<_> = running.into_iter().map(Running::finish).collect();
        let (won, lost): (Vec<_>, Vec<_>) =
            outputs.iter().partition(|output| output.status.success());
        assert_eq!(won.len(), 1, "round {round}");
        for output in lost {
            assert_refused(output, "already", &format!("round {round}"));
        }
        let restored = place.work.join("Restored");
        assert_same(&expected, &tree(&restored), &format!("round {round}"));
        fs::remove_dir_all(&restored).unwrap();
        assert_eq!(place.names(), ["Tree", "Tree.ryp"]);
    }
}

#[test]
fn processes_that_encrypt_to_the_same_name_do_not_mix() {
    let place = Place::new();
    place.write("Tree/a", vec![1; 300_000]);
    place.write("Tree/sub/z", "z");
    let expected = tree(&place.work.join("Tree"));
    for round in 0..4 {
        let mut commands: Vec<_> = (0..4).map(|_| place.ryp(&["Tree"])).collect();
        let running: Vec<_> = commands.iter_mut().map(start).collect();
        let outputs: Vec<_> = running.into_iter().map(Running::finish).collect();
        let won = outputs.iter().filter(|output| output.status.success());
        assert_eq!(won.count(), 1, "round {round}");
        assert_eq!(place.names(), ["Tree", "Tree.ryp"]);
        place.succeed(&["-d", "-o", "Restored", "Tree.ryp"]);
        let restored = place.work.join("Restored");
        assert_same(&expected, &tree(&restored), &format!("round {round}"));
        fs::remove_dir_all(restored).unwrap();
        fs::remove_file(place.work.join("Tree.ryp")).unwrap();
    }
}

/// Large enough to do something while ryp works on it.
const BIG: usize = 12 << 20;
const MIB: u64 = 1 << 20;

impl Place {
    /// `Tree` with a large file, and small ones before and after it. While ryp reads the large one,
    /// everything that may run ahead of it does.
    fn write_big_tree(&self) {
        self.write("Tree/a/first", "first");
        self.write("Tree/big", vec![b'b'; BIG]);
        for i in 0..50 {
            self.write(&format!("Tree/later/{i:02}"), vec![i; 1000]);
        }
        self.write("Tree/z", "last");
    }

    /// How much of the large file is in an unfinished output. Smaller outputs do not count.
    fn staged_bytes(&self) -> u64 {
        let names = self.names();
        let Some(stage) = names.iter().find(|name| is_stage(name)) else {
            return 0;
        };
        let stage = self.work.join(stage);
        let big = stage.join("big");
        let path = if stage.is_dir() { big } else { stage };
        fs::metadata(path).map_or(0, |metadata| metadata.len())
    }

    /// Starts a job and returns when it has written a part of the large file. Unix stops the process
    /// there. On other systems it goes on, and can even end before the test does its next step.
    fn start_halfway(&self, command: &mut Command) -> Running {
        let before = tree(&self.work);
        for _ in 0..100 {
            let mut running = start(command);
            while self.staged_bytes() < MIB && !running.has_ended() {
                thread::sleep(Duration::from_micros(100));
            }
            #[cfg(unix)]
            unix::pause(&running);
            // The pipeline holds up to 6 MiB more, so ryp has not seen the end of the file.
            if (MIB..=4 * MIB).contains(&self.staged_bytes()) {
                return running;
            }
            drop(running);
            self.reset(&before);
        }
        panic!("ryp is always faster than this test");
    }

    /// Undoes everything that a job did.
    fn reset(&self, before: &Tree) {
        for name in self.names() {
            if !before.contains_key(Path::new(&name)) {
                let path = self.work.join(name);
                fs::remove_file(&path)
                    .or_else(|_| fs::remove_dir_all(&path))
                    .unwrap();
            }
        }
        for (path, entry) in before {
            let path = self.work.join(path);
            if let Entry::File(content) = entry
                && !path.exists()
            {
                fs::write(path, content).unwrap();
            }
        }
    }
}

#[test]
fn a_target_that_appears_during_the_job_stays() {
    let place = Place::new();
    place.write_big_tree();
    place.succeed(&["-o", "Archive.ryp", "Tree"]);
    let source = tree(&place.work.join("Tree"));
    let cases: [(&[&str], &str, bool); 3] = [
        (&["Tree"], "Tree.ryp", false),
        (&["-d", "Archive.ryp"], "Archive", false),
        (&["-d", "-f", "Archive.ryp"], "Archive", true),
    ];
    for (args, name, as_directory) in cases {
        let target = place.work.join(name);
        let running = place.start_halfway(&mut place.ryp(args));
        let created = if as_directory {
            fs::create_dir(&target)
        } else {
            fs::File::create_new(&target).map(drop)
        };
        let before = place.without_stage();
        #[cfg(unix)]
        unix::resume(&running);
        let output = running.finish();
        match created {
            Ok(()) => {
                assert_refused(&output, "already exists", name);
                assert_same(&before, &tree(&place.work), name);
            }
            // Only possible where the job was not stopped. Then it was complete before.
            Err(error) if cfg!(not(unix)) && error.kind() == ErrorKind::AlreadyExists => {
                assert_success(&output);
                if target.is_dir() {
                    assert_same(&source, &tree(&target), name);
                }
            }
            Err(error) => panic!("{name}: {error}"),
        }
        fs::remove_file(&target)
            .or_else(|_| fs::remove_dir_all(&target))
            .unwrap();
    }
}

#[cfg(unix)]
mod unix {
    use std::ffi::{CString, OsStr};
    use std::io::{Seek, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::os::unix::process::CommandExt;

    use super::*;

    const WORKERS: [&str; 4] = ["0", "1", "2", "4"];

    fn send(running: &Running, signal: libc::c_int) {
        let id = running.0.as_ref().unwrap().id();
        // SAFETY: the child is not reaped yet, so the number is still its own.
        assert_eq!(unsafe { libc::kill(id as libc::pid_t, signal) }, 0);
    }

    /// Stops all threads of the process. Returns when it has stopped or ended.
    pub fn pause(running: &Running) {
        send(running, libc::SIGSTOP);
        let id = running.0.as_ref().unwrap().id();
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::uninit();
        // SAFETY: `info` has room for the result. WNOWAIT leaves the child for `Child::wait`.
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                id as libc::id_t,
                info.as_mut_ptr(),
                libc::WSTOPPED | libc::WEXITED | libc::WNOWAIT,
            )
        };
        assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
    }

    pub fn resume(running: &Running) {
        send(running, libc::SIGCONT);
    }

    /// Lowers limits of the program. Writes over the size fail like writes to a full disk.
    fn limit(command: &mut Command, files: Option<u64>, size: Option<u64>) -> &mut Command {
        let limit = |value| libc::rlimit {
            rlim_cur: value,
            rlim_max: value,
        };
        // SAFETY: the closure only makes system calls that are allowed between fork and exec.
        unsafe {
            command.pre_exec(move || {
                let mut result = 0;
                if let Some(files) = files {
                    result |= libc::setrlimit(libc::RLIMIT_NOFILE, &limit(files));
                }
                if let Some(size) = size {
                    libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                    result |= libc::setrlimit(libc::RLIMIT_FSIZE, &limit(size));
                }
                if result == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            })
        }
    }

    /// The program that runs the tests can ignore signals, and children inherit that.
    fn with_default_signals(command: &mut Command) -> &mut Command {
        // SAFETY: the closure only makes system calls that are allowed between fork and exec.
        unsafe {
            command.pre_exec(|| {
                for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                    libc::signal(signal, libc::SIG_DFL);
                }
                Ok(())
            })
        }
    }

    fn set_mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o777
    }

    fn is_root() -> bool {
        // SAFETY: the call has no conditions.
        let root = unsafe { libc::geteuid() } == 0;
        if root {
            eprintln!("skipped: root can read and write everything");
        }
        root
    }

    #[test]
    fn special_files_are_refused_without_waiting_for_them() {
        let place = Place::new();
        place.write("Tree/a", "a");
        place.write("Tree/sub/z", "z");
        let message = "is not a regular file or folder";
        for at in ["Tree/special", "Tree/sub/special"] {
            let at = place.work.join(at);
            let path = CString::new(at.as_os_str().as_bytes()).unwrap();
            // SAFETY: the path is a C string.
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
            for workers in WORKERS {
                let mut command = place.ryp(&["-f", "Tree"]);
                place.refuse(command.env("RYP_TREE_WORKERS", workers), message);
            }
            fs::remove_file(&at).unwrap();

            let socket = match UnixListener::bind(&at) {
                Ok(socket) => socket,
                Err(error) if error.kind() == ErrorKind::InvalidInput => {
                    eprintln!("skipped: the path is too long for a socket");
                    continue;
                }
                Err(error) => panic!("{error}"),
            };
            place.refuse(&mut place.ryp(&["Tree"]), message);
            drop(socket);
            fs::remove_file(&at).unwrap();
        }
        // Only root can create devices, but every system has some here.
        place.refuse(&mut place.ryp(&["-o", "x.ryp", "/dev"]), "/dev");
        place.refuse(
            &mut place.ryp(&["-o", "x.ryp", "/dev/null"]),
            "non-regular file",
        );
    }

    #[test]
    fn names_that_are_not_portable_are_refused() {
        let place = Place::new();
        place.write("Tree/a", "a");
        for (name, shown) in [
            (&b"a:b"[..], "a:b"),
            (b"con", "con"),
            (b"Aux.txt", "Aux.txt"),
            (b"dot.", "dot."),
            (b"space ", "space "),
            (b"back\\slash", "back\\slash"),
            (b"what?", "what?"),
            (b"two\nlines", "two\\u{a}lines"),
            (b"\x1b[31mred", "\\u{1b}[31mred"),
            (b"not\xffunicode", "not\\xffunicode"),
        ] {
            for parent in ["Tree", "Tree/sub"] {
                let parent = place.work.join(parent);
                fs::create_dir_all(&parent).unwrap();
                let path = parent.join(OsStr::from_bytes(name));
                for as_directory in [false, true] {
                    let created = if as_directory {
                        fs::create_dir(&path)
                    } else {
                        fs::write(&path, "content")
                    };
                    if let Err(error) = created {
                        eprintln!("skipped: this filesystem refuses {shown}: {error}");
                        continue;
                    }
                    let mut command = place.ryp(&["-f", "Tree"]);
                    place.refuse(&mut command, shown);
                    fs::remove_file(&path)
                        .or_else(|_| fs::remove_dir(&path))
                        .unwrap();
                }
            }
        }
    }

    /// What happens where a filesystem does not tell them apart is in `src/malformed_trees.rs`.
    #[test]
    fn names_that_differ_only_in_case_or_normalization_are_kept() {
        let place = Place::new();
        for (one, other) in [("Name", "name"), ("caf\u{e9}", "cafe\u{301}")] {
            place.write(&format!("Tree/{one}"), one);
            if place.work.join("Tree").join(other).exists() {
                eprintln!("skipped: '{one}' and '{other}' are the same on this filesystem");
            } else {
                place.write(&format!("Tree/{other}"), other);
            }
        }
        place.succeed(&["Tree"]);
        place.succeed(&["-d", "-o", "Restored", "Tree.ryp"]);
        let [source, restored] = ["Tree", "Restored"].map(|name| tree(&place.work.join(name)));
        assert_same(&source, &restored, "restored");
    }

    /// The unreadable entry comes first, so workers have read later ones when its error is found.
    #[test]
    fn unreadable_entries_are_refused() {
        if is_root() {
            return;
        }
        let place = Place::new();
        place.write("Tree/0/inner", "inner");
        place.write("Tree/1", "file");
        for i in 2..60 {
            place.write(&format!("Tree/{i}"), vec![i; 1000]);
        }
        for (name, bits) in [("0", 0o000), ("0", 0o300), ("0", 0o600), ("1", 0o000)] {
            let path = place.work.join("Tree").join(name);
            let normal = mode(&path);
            set_mode(&path, bits);
            for workers in WORKERS {
                let mut command = place.ryp(&["Tree"]);
                command.env("RYP_TREE_WORKERS", workers);
                let shown = format!("Tree/{name}");
                place.refuse(&mut command, &shown);
                let output = start(&mut command).finish();
                assert!(stderr_text(&output).contains("Permission denied"));
            }
            set_mode(&path, normal);
        }
        set_mode(&place.work.join("Tree"), 0o000);
        place.refuse(&mut place.ryp(&["Tree"]), "Permission denied");
        set_mode(&place.work.join("Tree"), 0o700);

        // A target directory without the right to write.
        place.succeed(&["Tree"]);
        fs::create_dir(place.work.join("locked")).unwrap();
        set_mode(&place.work.join("locked"), 0o500);
        for args in [
            ["-o", "locked/x.ryp", "Tree"].as_slice(),
            &["-d", "-o", "locked/x", "Tree.ryp"],
        ] {
            place.refuse(&mut place.ryp(args), "Permission denied");
        }
        set_mode(&place.work.join("locked"), 0o700);
    }

    #[test]
    fn a_full_disk_leaves_nothing() {
        let too_large = format!("os error {}", libc::EFBIG);
        let place = Place::new();
        for i in 0..20 {
            place.write(&format!("Small/{i:02}"), "fits");
        }
        // A worker writes the first one, and the parser the second one.
        place.write("Small/10-worker", vec![1; 200_000]);
        place.write("Large/a", "fits");
        place.write("Large/parser", vec![1; 1_000_000]);
        place.write("Large/z", "fits");
        for name in ["Small", "Large"] {
            let archive = format!("Archive of {name}.ryp");
            for workers in WORKERS {
                // The smallest size does not even hold the header.
                for size in [10, 100_000] {
                    let mut command = place.ryp(&[name]);
                    command.env("RYP_TREE_WORKERS", workers);
                    place.refuse(limit(&mut command, None, Some(size)), &too_large);
                }
            }
            place.succeed(&["-o", &archive, name]);
            for workers in WORKERS {
                for size in [1, 100_000] {
                    let mut command = place.ryp(&["-d", &archive]);
                    command.env("RYP_TREE_WORKERS", workers);
                    place.refuse(limit(&mut command, None, Some(size)), &too_large);
                }
            }
            // Nothing is written, so there is nothing that can be full.
            let mut command = place.ryp(&["--verify", &archive]);
            assert_success(&start(limit(&mut command, None, Some(0))).finish());
        }
    }

    #[test]
    fn a_full_disk_keeps_the_file_that_force_would_replace() {
        let too_large = format!("os error {}", libc::EFBIG);
        let place = Place::new();
        place.write("data", vec![1; 1_000_000]);
        place.succeed(&["data"]);
        place.write("data", "old content");
        for args in [["-d", "-f", "data.ryp"], ["-d", "-fD", "data.ryp"]] {
            let mut command = place.ryp(&args);
            place.refuse(limit(&mut command, None, Some(100_000)), &too_large);
        }
        place.write("data", vec![1; 1_000_000]);
        place.write("data.ryp", "old archive");
        let mut command = place.ryp(&["-f", "data"]);
        place.refuse(limit(&mut command, None, Some(100_000)), &too_large);
    }

    /// Runs a job with few handles. It works, or it fails with a clear message and leaves nothing.
    fn run_with_handles(place: &Place, args: &[&str], files: u64) -> bool {
        let case = format!("{args:?} with {files} handles");
        let before = tree(place.temp.path());
        let output = start(limit(&mut place.ryp(args), Some(files), None)).finish();
        if output.status.success() {
            if args[0] == "-d" {
                let [source, restored] = ["Tree", "x"].map(|name| place.work.join(name));
                assert_same(&tree(&source), &tree(&restored), &case);
                fs::remove_dir_all(restored).unwrap();
            } else {
                place.succeed(&["--verify", "x.ryp"]);
                fs::remove_file(place.work.join("x.ryp")).unwrap();
            }
        } else {
            assert_refused(&output, "Too many open files", &case);
        }
        assert_same(&before, &tree(place.temp.path()), &case);
        output.status.success()
    }

    /// Every level needs an open directory, so near the limit each step of a job can be the one that
    /// fails. Two levels must always work with 64 handles.
    fn try_few_handles(options: &[&str], extension: &str) {
        let mut results = [0, 0];
        for depth in [2, 10, 50, 52, 54, 56, 58, 60, 100, 200] {
            let place = Place::new();
            let mut path = "Tree".to_string();
            for level in 0..depth {
                path += "/d";
                if level % 10 == 0 {
                    place.write(&format!("{path}/file"), vec![1; 300_000]);
                }
            }
            place.write(&format!("{path}/last"), "last");
            place.succeed(&["Tree"]);
            let input = format!("Tree{extension}");
            let args = [options, &[&input]].concat();
            let limits = if depth == 2 { 8..=20 } else { 20..=20 };
            for files in limits.chain([64]) {
                let worked = run_with_handles(&place, &args, files);
                assert!(worked || depth > 2 || files < 64);
                results[usize::from(worked)] += 1;
            }
        }
        assert!(!results.contains(&0), "{results:?}");
    }

    #[test]
    fn an_encryption_with_too_few_handles_fails_clearly() {
        try_few_handles(&["-o", "x.ryp"], "");
    }

    #[test]
    fn a_restore_with_too_few_handles_fails_clearly() {
        try_few_handles(&["-d", "-o", "x"], ".ryp");
    }

    /// The process stands still while the source changes, so ryp has read a part of the large file, and
    /// everything that may run ahead has.
    #[test]
    fn changes_of_the_source_are_found() {
        let append = |path: &Path| {
            let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
            file.write_all(b"more").unwrap();
        };
        let overwrite = |path: &Path| {
            let mut file = fs::OpenOptions::new().write(true).open(path).unwrap();
            file.seek(std::io::SeekFrom::End(-4)).unwrap();
            file.write_all(b"diff").unwrap();
        };
        let cut = |path: &Path| {
            let file = fs::OpenOptions::new().write(true).open(path).unwrap();
            file.set_len(BIG as u64 / 2 + 1).unwrap();
        };
        let replace = |path: &Path, target: PathBuf| {
            fs::remove_file(path).unwrap();
            symlink(target, path).unwrap();
        };
        type Change<'a> = &'a (dyn Fn(&Path, &Path) + Sync);
        // What was read ahead or not decides about the message for later entries.
        let changes: [(&str, Change, &str); 10] = [
            (
                "the file grows",
                &|tree, _| append(&tree.join("big")),
                "'Tree/big' changed",
            ),
            (
                "the file shrinks",
                &|tree, _| cut(&tree.join("big")),
                "'Tree/big' became shorter",
            ),
            (
                "other content",
                &|tree, _| overwrite(&tree.join("big")),
                "'Tree/big' changed",
            ),
            (
                "another file with the name",
                &|tree, _| {
                    fs::remove_file(tree.join("big")).unwrap();
                    fs::write(tree.join("big"), "other").unwrap();
                },
                "changed",
            ),
            (
                "a new file",
                &|tree, _| fs::write(tree.join("new"), "").unwrap(),
                "'Tree' changed",
            ),
            (
                "a file less",
                &|tree, _| fs::remove_file(tree.join("z")).unwrap(),
                "'Tree",
            ),
            (
                "a file becomes a link",
                &|tree, outside| replace(&tree.join("z"), outside.join("sentinel")),
                "'Tree",
            ),
            (
                "the next file becomes a link",
                &|tree, outside| replace(&tree.join("later/00"), outside.join("sentinel")),
                "'Tree/later",
            ),
            (
                "a directory becomes a link",
                &|tree, outside| {
                    fs::rename(tree.join("later"), tree.join("later 2")).unwrap();
                    symlink(outside.join("folder"), tree.join("later")).unwrap();
                },
                "'Tree",
            ),
            (
                "a directory less",
                &|tree, _| fs::rename(tree.join("later"), tree.with_file_name("moved")).unwrap(),
                "'Tree",
            ),
        ];
        thread::scope(|scope| {
            for workers in ["0", "2"] {
                scope.spawn(move || {
                    for (case, change, message) in &changes {
                        let place = Place::new();
                        place.write_big_tree();
                        let mut command = place.ryp(&["Tree"]);
                        command.env("RYP_TREE_WORKERS", workers);
                        let running = place.start_halfway(&mut command);
                        change(&place.work.join("Tree"), &place.outside());
                        let before = place.without_stage();
                        resume(&running);
                        let case = format!("{case}, {workers} workers");
                        assert_refused(&running.finish(), message, &case);
                        assert_same(&before, &tree(&place.work), &case);
                    }
                });
            }
        });
    }

    /// A worker can have read the file before or can read it later. Both are right, a mixture is not.
    #[test]
    fn a_later_file_that_changes_is_kept_as_a_whole() {
        for workers in WORKERS {
            let place = Place::new();
            place.write_big_tree();
            place.write("Tree/later/00", vec![b'o'; 100_000]);
            let mut command = place.ryp(&["Tree"]);
            command.env("RYP_TREE_WORKERS", workers);
            let running = place.start_halfway(&mut command);
            place.write("Tree/later/00", vec![b'n'; 100_000]);
            resume(&running);
            let output = running.finish();
            if !output.status.success() {
                assert_refused(&output, "changed", workers);
                assert_eq!(place.names(), ["Tree"]);
                continue;
            }
            place.succeed(&["-d", "-o", "Restored", "Tree.ryp"]);
            let restored = fs::read(place.work.join("Restored/later/00")).unwrap();
            assert_eq!(restored.len(), 100_000);
            assert!(restored.iter().all(|byte| *byte == restored[0]));
        }
    }

    #[test]
    fn a_slower_process_does_not_replace_the_result_of_another_one() {
        let place = Place::new();
        place.write_big_tree();
        let source = tree(&place.work.join("Tree"));
        place.succeed(&["-o", "Archive.ryp", "Tree"]);
        let jobs: [&[&str]; 2] = [&["Tree"], &["-d", "Archive.ryp"]];
        for args in jobs {
            let slower = place.start_halfway(&mut place.ryp(args));
            place.succeed(args);
            let before = place.without_stage();
            resume(&slower);
            assert_refused(&slower.finish(), "already exists", &format!("{args:?}"));
            assert_same(&before, &tree(&place.work), &format!("{args:?}"));
        }
        assert_same(&source, &tree(&place.work.join("Archive")), "restored");
    }

    /// Also from the first moment on, because nobody else may see a part of the content.
    #[test]
    fn unfinished_output_is_private() {
        let place = Place::new();
        place.write_big_tree();
        let stage = || {
            let names = place.names();
            place
                .work
                .join(names.iter().find(|name| is_stage(name)).unwrap())
        };
        let running = place.start_halfway(&mut place.ryp(&["-o", "Archive.ryp", "Tree"]));
        assert_eq!(mode(&stage()), 0o600);
        resume(&running);
        assert_success(&running.finish());

        let running = place.start_halfway(&mut place.ryp(&["-d", "Archive.ryp"]));
        let stage = stage();
        assert_eq!(mode(&stage), 0o700);
        for path in tree(&stage).keys() {
            let path = stage.join(path);
            let expected = if path.is_dir() { 0o700 } else { 0o600 };
            assert_eq!(mode(&path), expected, "{}", path.display());
        }
        resume(&running);
        assert_success(&running.finish());
        assert_eq!(place.names(), ["Archive", "Archive.ryp", "Tree"]);
    }

    /// The program keeps the directories open that it writes to, so another name leads nowhere.
    #[test]
    fn a_link_in_the_stage_does_not_lead_outside() {
        for workers in ["0", "2"] {
            let place = Place::new();
            place.write_big_tree();
            place.succeed(&["Tree"]);
            let mut command = place.ryp(&["-d", "-o", "Restored", "Tree.ryp"]);
            command.env("RYP_TREE_WORKERS", workers);
            let running = place.start_halfway(&mut command);
            let names = place.names();
            let stage = names.iter().find(|name| is_stage(name)).unwrap();
            // The parser creates this directory after the large file.
            symlink(
                place.outside().join("folder"),
                place.work.join(stage).join("later"),
            )
            .unwrap();
            resume(&running);
            assert_refused(&running.finish(), "'later'", workers);
            assert_eq!(place.names(), ["Tree", "Tree.ryp"]);
        }
    }

    #[test]
    fn an_interrupted_encryption_leaves_nothing_and_skips_the_rest() {
        let place = Place::new();
        place.write_big_tree();
        place.write("before.txt", "before");
        place.write("later.txt", "later");
        let before = tree(&place.work);
        let default = std::iter::repeat("2").zip([libc::SIGTERM, libc::SIGHUP]);
        for (workers, signal) in WORKERS
            .map(|workers| (workers, libc::SIGINT))
            .into_iter()
            .chain(default)
        {
            let case = format!("signal {signal}, {workers} workers");
            let mut command = place.ryp(&["before.txt", "Tree", "later.txt"]);
            command.env("RYP_TREE_WORKERS", workers);
            let running = place.start_halfway(with_default_signals(&mut command));
            send(&running, signal);
            resume(&running);
            assert_refused(&running.finish(), "Interrupted", &case);
            // The first job was complete before.
            place.succeed(&["--verify", "before.txt.ryp"]);
            fs::remove_file(place.work.join("before.txt.ryp")).unwrap();
            assert_same(&before, &tree(&place.work), &case);
        }
    }

    #[test]
    fn an_interrupted_restore_leaves_nothing_and_skips_the_rest() {
        let place = Place::new();
        place.write_big_tree();
        place.write("before.txt", "before");
        place.write("later.txt", "later");
        place.succeed(&["before.txt", "Tree", "later.txt"]);
        for name in ["before.txt", "later.txt"] {
            fs::remove_file(place.work.join(name)).unwrap();
        }
        fs::rename(place.work.join("Tree"), place.work.join("Original")).unwrap();
        let before = tree(&place.work);
        for workers in WORKERS {
            let mut command = place.ryp(&["-d", "before.txt.ryp", "Tree.ryp", "later.txt.ryp"]);
            command.env("RYP_TREE_WORKERS", workers);
            let running = place.start_halfway(with_default_signals(&mut command));
            send(&running, libc::SIGINT);
            resume(&running);
            assert_refused(&running.finish(), "Interrupted", workers);
            let first = place.work.join("before.txt");
            assert_eq!(fs::read(&first).unwrap(), b"before");
            fs::remove_file(first).unwrap();
            assert_same(&before, &tree(&place.work), workers);
        }
    }

    #[test]
    fn an_interrupted_batch_deletes_no_source() {
        let place = Place::new();
        place.write("before.txt", "before");
        place.write("big", vec![b'b'; BIG]);
        place.write("later.txt", "later");
        let before = tree(&place.work);
        let mut command = place.ryp(&["-D", "before.txt", "big", "later.txt"]);
        let running = place.start_halfway(with_default_signals(&mut command));
        send(&running, libc::SIGINT);
        resume(&running);
        assert_refused(&running.finish(), "Interrupted", "-D");
        place.succeed(&["--verify", "before.txt.ryp"]);
        fs::remove_file(place.work.join("before.txt.ryp")).unwrap();
        assert_same(&before, &tree(&place.work), "-D");
    }

    #[test]
    fn a_stage_that_cannot_be_deleted_is_named() {
        if is_root() {
            return;
        }
        let place = Place::new();
        place.write_big_tree();
        place.succeed(&["Tree"]);
        // Without workers the first file is complete when the large one starts.
        let mut command = place.ryp(&["-d", "-o", "Restored", "Tree.ryp"]);
        command.env("RYP_TREE_WORKERS", "0");
        let running = place.start_halfway(with_default_signals(&mut command));
        let names = place.names();
        let stage = names.iter().find(|name| is_stage(name)).unwrap();
        let locked = place.work.join(stage).join("a");
        set_mode(&locked, 0o500);
        send(&running, libc::SIGINT);
        resume(&running);
        let output = running.finish();
        assert_refused(&output, &format!("remains in '{stage}'"), "locked");
        assert!(stderr_text(&output).contains("Interrupted"));
        assert_eq!(place.names(), [stage, "Tree", "Tree.ryp"]);
        let left: Vec<_> = tree(&place.work.join(stage)).into_keys().collect();
        assert_eq!(left, [Path::new("a"), Path::new("a/first")]);
        set_mode(&locked, 0o700);
    }

    /// A volume of 4 MiB, inside the source and as the place of the output.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "attaches a disk image"]
    fn a_small_volume() {
        struct Volume(PathBuf);
        impl Drop for Volume {
            fn drop(&mut self) {
                let mut detach = Command::new("hdiutil");
                detach.arg("detach").arg(&self.0).output().ok();
            }
        }

        let place = Place::new();
        place.write("Tree/a", vec![1; 8_000_000]);
        place.succeed(&["Tree"]);
        let mount = place.work.join("Tree/mount");
        fs::create_dir(&mount).unwrap();
        let images = tempfile::tempdir().unwrap();
        let image = images.path().join("image.dmg");
        let mut create = Command::new("hdiutil");
        create.args(["create", "-size", "4m", "-fs", "HFS+", "-volname", "ryp"]);
        assert_success(&create.arg(&image).output().unwrap());
        let mut attach = Command::new("hdiutil");
        attach.args(["attach", "-nobrowse", "-mountpoint"]);
        assert_success(&attach.arg(&mount).arg(&image).output().unwrap());
        let _volume = Volume(mount.clone());

        place.refuse(
            &mut place.ryp(&["-o", "x.ryp", "Tree"]),
            "is on another disk or mount",
        );
        fs::create_dir(mount.join("out")).unwrap();
        for workers in WORKERS {
            let mut command = place.ryp(&["-d", "-o", "Tree/mount/out/x", "Tree.ryp"]);
            place.refuse(command.env("RYP_TREE_WORKERS", workers), "No space left");
        }
    }
}
