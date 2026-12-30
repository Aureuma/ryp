//! Checks of all named inputs before ryp asks for a password. They cannot replace the checks when a
//! job runs, because files can change in between.

use std::collections::HashMap;
use std::fs::{self, Metadata};
use std::io;
use std::iter;
use std::path::{Path, PathBuf};

use anyhow::{Context, anyhow, bail, ensure};

use crate::cli::CryptDirection;
use crate::cli::io_streams::Suffixes;
use crate::commands::{Destination, Job, Source};
use crate::errors::CompositeError;
use crate::io_streams::InputStream;
use crate::tree::name::printable;
use crate::ui::UI;
use crate::util;

pub(crate) struct PlanOptions<'a> {
    pub direction: CryptDirection,
    pub suffixes: &'a Suffixes,
    /// `--output`. Only valid with one input.
    pub output: Option<&'a Path>,
    pub force: bool,
    pub interactive: bool,
}

/// Makes one job per input, in order. Problems of an input are in its job.
pub(crate) fn plan_named_inputs(inputs: &[String], options: &PlanOptions) -> Vec<Job> {
    let mut plans: Vec<Plan> = inputs
        .iter()
        .map(|input| Plan::new(input.into(), options))
        .collect();
    let conflicts = find_conflicts(&plans);
    for (plan, conflict) in plans.iter_mut().zip(conflicts) {
        if let Some(conflict) = conflict {
            plan.destination = Err(conflict);
        }
    }
    plans.into_iter().map(Plan::into_job).collect()
}

/// Reports the errors and fails if there is nothing to run, or if `--discard-inputs` is set and any
/// input is not usable.
pub(crate) fn check_batch(
    jobs: Vec<Job>,
    discard_inputs: bool,
    ui: &dyn UI,
) -> anyhow::Result<Vec<Job>> {
    if discard_inputs {
        for job in &jobs {
            if let Source::Tree { path } = &job.source {
                bail!(
                    "'{}' is a folder. ryp never deletes folders, so --discard-inputs (-D) can't be used here. Nothing was encrypted.",
                    show(path)
                );
            }
        }
    }

    let total = jobs.len();
    let failed = jobs.iter().filter(|job| job.destination.is_err()).count();
    if failed == 0 || (failed < total && !discard_inputs) {
        return Ok(jobs);
    }

    let errors: Vec<_> = jobs
        .into_iter()
        .filter_map(|job| job.destination.err())
        .collect();
    for error in &errors {
        ui.print_error(error).ok();
    }
    if failed < total {
        bail!("Nothing was done, because --discard-inputs (-D) needs every input to be usable.");
    }
    Err(CompositeError { errors }.into())
}

/// The name for a restored directory if the first one is taken.
pub(crate) fn restored_path(path: &Path) -> PathBuf {
    append(path, " (restored)")
}

/// The error for a directory where an encrypted file is needed.
pub(crate) fn not_an_encrypted_file(path: &Path, suffixes: &Suffixes) -> anyhow::Error {
    let path: PathBuf = path.components().collect();
    let hint = match path.file_name() {
        Some(_) => format!(", for example '{}'", show(&suffixes.encrypted_path(&path))),
        None => String::new(),
    };
    anyhow!(
        "{}: This is a folder. Select the encrypted file instead{hint}.",
        show(&path)
    )
}

struct Plan {
    /// As given. For a directory to encrypt, a path that ends with its real name.
    input: PathBuf,
    is_tree: bool,
    destination: anyhow::Result<Destination>,
    /// Every path that the job can create or replace. Empty if the job can't run.
    outputs: Vec<PathBuf>,
}

impl Plan {
    fn new(input: PathBuf, options: &PlanOptions) -> Plan {
        let mut plan = Plan {
            input,
            is_tree: false,
            destination: Ok(Destination::Nothing),
            outputs: vec![],
        };
        plan.destination = plan.prepare(options);
        plan
    }

    fn prepare(&mut self, options: &PlanOptions) -> anyhow::Result<Destination> {
        if options.direction == CryptDirection::Encrypt {
            if let Some(directory) = find_directory(&self.input)? {
                self.input = directory;
                self.is_tree = true;
            }
        } else if fs::metadata(&self.input).is_ok_and(|metadata| metadata.is_dir()) {
            return Err(not_an_encrypted_file(&self.input, options.suffixes));
        }
        if !self.is_tree {
            check_file(&self.input, options.force)?;
        }

        let destination = self.choose_destination(options)?;
        self.outputs = self.check_destination(&destination, options)?;
        Ok(destination)
    }

    fn choose_destination(&self, options: &PlanOptions) -> anyhow::Result<Destination> {
        let suffixes = options.suffixes;
        let explicit = options.output.map(explicit_output).transpose()?;
        Ok(match options.direction {
            CryptDirection::Verify => Destination::Nothing,
            CryptDirection::Encrypt => {
                if !options.force && suffixes.looks_encrypted(&self.input) {
                    let input = show(&self.input);
                    if self.is_tree {
                        bail!(
                            "{input}: Folder already has encrypted extension, skipping. Use force (-f) to override."
                        );
                    }
                    bail!(
                        "{input}: File already has encrypted extension, skipping. Did you mean to decrypt (-d) this file? Use streaming mode (-s) or force (-f) to override."
                    );
                }
                let path = match explicit {
                    Some(path) => {
                        suffixes.check_encrypted_path(&path)?;
                        path
                    }
                    None => suffixes.encrypted_path(&self.input),
                };
                Destination::Encrypted { path }
            }
            CryptDirection::Decrypt => Destination::Decrypted {
                explicit: explicit.is_some(),
                path: match explicit {
                    Some(path) => path,
                    None => suffixes.decrypted_path(&self.input)?,
                },
            },
        })
    }

    /// Fails if the output can't be created. Returns the paths that the job can create or replace.
    fn check_destination(
        &self,
        destination: &Destination,
        options: &PlanOptions,
    ) -> anyhow::Result<Vec<PathBuf>> {
        let (path, can_rename) = match destination {
            Destination::Encrypted { path } => (path, false),
            // Until the password is known, the input can be a directory, which can get another name.
            Destination::Decrypted { path, explicit } => (path, options.interactive && !explicit),
            Destination::Stdout(_) | Destination::Nothing => return Ok(vec![]),
        };
        let Some(existing) = find_output(path)? else {
            return Ok(vec![path.clone()]);
        };

        let mut outputs = vec![];
        // A link counts as the file that it leads to, but only if there is one.
        let is_file = existing.is_file() || fs::metadata(path).is_ok_and(|target| target.is_file());
        if options.force && !self.is_tree && is_file {
            outputs.push(path.clone());
        }
        if can_rename {
            let restored = restored_path(path);
            if find_output(&restored)?.is_none() {
                outputs.push(restored);
            } else if outputs.is_empty() {
                bail!(
                    "Error creating '{}': This name and '{}' are already in use. Choose another name, for example: ryp -d -o \"{}\" \"{}\"",
                    show(path),
                    show(&restored),
                    show(&append(path, " 2")),
                    show(&self.input)
                );
            }
        }
        if outputs.is_empty() {
            let hint = if self.is_tree {
                "An encrypted folder never replaces anything. Choose another name with --output (-o)."
            } else if is_file {
                "Use --force (-f) to replace the file, or choose another name with --output (-o)."
            } else {
                "Choose another name with --output (-o)."
            };
            bail!(
                "Error creating '{}': This name is already in use. {hint}",
                show(path)
            );
        }
        Ok(outputs)
    }

    fn into_job(self) -> Job {
        let source = if self.is_tree && self.destination.is_ok() {
            Source::Tree { path: self.input }
        } else {
            Source::Bytes(InputStream::File { path: self.input })
        };
        Job {
            source,
            destination: self.destination,
        }
    }
}

fn show(path: &Path) -> String {
    printable(path.as_os_str())
}

fn append(path: &Path, text: &str) -> PathBuf {
    let mut path = path.as_os_str().to_os_string();
    path.push(text);
    path.into()
}

/// The directory that contains this name.
fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// If the input is a directory, returns its path in a form that ends with its real name.
fn find_directory(input: &Path) -> anyhow::Result<Option<PathBuf>> {
    // A trailing separator or '.' makes the system follow a link. `components` drops both.
    let mut path: PathBuf = input.components().collect();
    if path.file_name().is_none() && path.exists() {
        path = resolve(&path).with_context(|| format!("Error opening '{}'", show(input)))?;
    }
    let Ok(metadata) = fs::symlink_metadata(&path) else {
        return Ok(None);
    };
    if metadata.is_symlink() {
        ensure!(
            !path.is_dir(),
            "{}: This is a link to a folder. Select the folder itself.",
            show(input)
        );
        return Ok(None);
    }
    if !metadata.is_dir() {
        return Ok(None);
    }
    ensure!(
        path.file_name().is_some(),
        "{}: This folder has no name because it is the root of a filesystem. Select a folder inside it.",
        show(input)
    );
    Ok(Some(path))
}

/// Finds the real name of a path that ends with '.' or '..'.
#[cfg(unix)]
fn resolve(path: &Path) -> io::Result<PathBuf> {
    fs::canonicalize(path)
}

/// Finds the real name of a path that ends with '.' or '..'. Windows resolves '..' by name, and
/// `canonicalize` would give a `\\?\` path.
#[cfg(not(unix))]
fn resolve(path: &Path) -> io::Result<PathBuf> {
    std::path::absolute(path)
}

/// The checks of `InputStream::open`, without opening anything.
fn check_file(path: &Path, force: bool) -> anyhow::Result<()> {
    let opening = || format!("Error opening '{}'", show(path));
    fs::metadata(path).with_context(opening)?;
    if force {
        return Ok(());
    }
    let metadata = fs::symlink_metadata(path).with_context(opening)?;
    let problem = if metadata.is_symlink() {
        "a symlink"
    } else if !metadata.is_file() {
        "non-regular file"
    } else if util::num_hardlinks(&metadata) != 1 {
        "a file with hard links"
    } else {
        return Ok(());
    };
    bail!(
        "{}: Can't encrypt/decrypt {problem}. Use streaming mode (-s) or force (-f) to override.",
        show(path)
    )
}

/// Checks the value of `--output`.
fn explicit_output(output: &Path) -> anyhow::Result<PathBuf> {
    ensure!(
        output != "-",
        "--output (-o) needs a name. Use streaming mode (-s) to write to standard output."
    );
    let path: PathBuf = output.components().collect();
    ensure!(
        path.file_name().is_some(),
        "--output (-o): '{}' is not a name for a new file or folder.",
        show(output)
    );
    let parent = parent_of(&path);
    ensure!(
        parent.is_dir(),
        "Error creating '{}': The folder '{}' does not exist.",
        show(&path),
        show(parent)
    );
    Ok(path)
}

/// What has this name now. A link counts, even if it leads nowhere.
fn find_output(path: &Path) -> anyhow::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("Error creating '{}'", show(path))),
    }
}

/// Equal for all paths to the same existing file or directory. Links are followed.
#[cfg(unix)]
type Identity = (u64, u64);

#[cfg(unix)]
fn identity(path: &Path) -> io::Result<Identity> {
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::metadata(path)?;
    Ok((metadata.dev(), metadata.ino()))
}

/// Equal for all paths to the same existing file or directory. Links are followed.
#[cfg(not(unix))]
type Identity = PathBuf;

#[cfg(not(unix))]
fn identity(path: &Path) -> io::Result<Identity> {
    fs::canonicalize(path)
}

/// Where a path leads, for comparison.
#[derive(PartialEq, Eq, Hash)]
enum Place {
    Existing(Identity),
    /// A free name: its directory, and the name in lower case.
    Free(Identity, String),
}

impl Place {
    /// `None` if the parent directory is missing too.
    fn of(path: &Path) -> Option<Place> {
        if let Ok(id) = identity(path) {
            return Some(Place::Existing(id));
        }
        let name = path.file_name()?.to_string_lossy().to_lowercase();
        Some(Place::Free(identity(parent_of(path)).ok()?, name))
    }
}

/// Whether the filesystem finds this existing file under a name in other case.
fn ignores_case(path: &Path) -> bool {
    let (Some(name), Ok(id)) = (path.file_name(), identity(path)) else {
        return false;
    };
    [name.to_ascii_uppercase(), name.to_ascii_lowercase()]
        .iter()
        .any(|other| {
            other != name && identity(&path.with_file_name(other)).is_ok_and(|other| other == id)
        })
}

/// One path that a job reads, creates or replaces.
struct Use<'a> {
    job: usize,
    path: &'a Path,
    writes: bool,
}

/// Finds the first conflict of every job with another job or with itself. All jobs of a conflict get
/// an error, because it is not clear which one the user wants.
fn find_conflicts(plans: &[Plan]) -> Vec<Option<anyhow::Error>> {
    let mut conflicts: Vec<Option<anyhow::Error>> = plans.iter().map(|_| None).collect();
    find_shared_paths(plans, &mut conflicts);
    find_overlapping_trees(plans, &mut conflicts);
    conflicts
}

fn find_shared_paths(plans: &[Plan], conflicts: &mut [Option<anyhow::Error>]) {
    let mut uses: HashMap<Place, Vec<Use>> = HashMap::new();
    for (job, plan) in plans.iter().enumerate() {
        let paths = iter::once((&plan.input, false))
            .chain(plan.outputs.iter().map(|output| (output, true)));
        for (path, writes) in paths {
            let Some(place) = Place::of(path) else {
                continue;
            };
            let new = Use { job, path, writes };
            let free = matches!(place, Place::Free(..));
            let others = uses.entry(place).or_default();
            for old in others.iter().filter(|old| old.writes || writes) {
                // Output names are derived from inputs in the same directory, so these inputs show
                // how the directory compares names.
                let same = !free
                    || old.path.file_name() == path.file_name()
                    || ignores_case(&plans[old.job].input)
                    || ignores_case(&plan.input);
                if same {
                    conflicts[job].get_or_insert_with(|| shared_path_error(&new, old, plans));
                    conflicts[old.job].get_or_insert_with(|| shared_path_error(old, &new, plans));
                }
            }
            others.push(new);
        }
    }
}

/// The error for the job of `this`.
fn shared_path_error(this: &Use, other: &Use, plans: &[Plan]) -> anyhow::Error {
    let path = show(this.path);
    if this.job == other.job {
        anyhow!("Error creating '{path}': The output is the input itself.")
    } else if !this.writes {
        anyhow!(
            "{path}: Another input of this command, '{}', would create or replace this file. Use separate commands.",
            show(&plans[other.job].input)
        )
    } else if other.writes {
        anyhow!(
            "Error creating '{path}': The inputs '{}' and '{}' have the same output.",
            show(&plans[this.job.min(other.job)].input),
            show(&plans[this.job.max(other.job)].input)
        )
    } else {
        anyhow!(
            "Error creating '{path}': It is also an input of this command. Use separate commands."
        )
    }
}

fn find_overlapping_trees(plans: &[Plan], conflicts: &mut [Option<anyhow::Error>]) {
    let runnable = || {
        plans
            .iter()
            .enumerate()
            .filter(|(_, plan)| plan.destination.is_ok())
    };
    let trees: HashMap<Identity, usize> = runnable()
        .filter(|(_, plan)| plan.is_tree)
        .filter_map(|(job, plan)| Some((identity(&plan.input).ok()?, job)))
        .collect();
    if trees.is_empty() {
        return;
    }

    for (job, plan) in runnable() {
        for path in iter::once(&plan.input).chain(&plan.outputs) {
            let Ok(parent) = fs::canonicalize(parent_of(path)) else {
                continue;
            };
            for directory in parent.ancestors() {
                let Some(&tree) = identity(directory).ok().and_then(|id| trees.get(&id)) else {
                    continue;
                };
                let (inner, outer) = (show(path), show(&plans[tree].input));
                if tree == job {
                    conflicts[job].get_or_insert_with(|| {
                        anyhow!("Error creating '{inner}': The output would be inside the folder '{outer}' that it encrypts. Choose another place.")
                    });
                } else {
                    conflicts[job].get_or_insert_with(|| {
                        anyhow!("{inner}: This is inside the folder '{outer}', which is also an input. Use separate commands.")
                    });
                    conflicts[tree].get_or_insert_with(|| {
                        anyhow!("{outer}: This folder contains '{inner}', which is also an input. Use separate commands.")
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_helpers::{PrintType, TestUI};

    struct Fixture {
        dir: tempfile::TempDir,
        suffixes: Suffixes,
        direction: CryptDirection,
        force: bool,
        interactive: bool,
    }

    impl Fixture {
        /// Creates empty files, and directories for names that end with '/'.
        fn new(direction: CryptDirection, entries: &[&str]) -> anyhow::Result<Fixture> {
            let dir = tempfile::TempDir::new()?;
            for entry in entries {
                let path = dir.path().join(entry);
                if entry.ends_with('/') {
                    fs::create_dir_all(path)?;
                } else {
                    fs::write(path, b"")?;
                }
            }
            Ok(Fixture {
                dir,
                suffixes: Suffixes::new(None)?,
                direction,
                force: false,
                interactive: false,
            })
        }

        fn plan(&self, inputs: &[&str]) -> Vec<Job> {
            let inputs: Vec<String> = inputs
                .iter()
                .map(|input| format!("{}/{input}", self.dir.path().display()))
                .collect();
            let options = PlanOptions {
                direction: self.direction,
                suffixes: &self.suffixes,
                output: None,
                force: self.force,
                interactive: self.interactive,
            };
            plan_named_inputs(&inputs, &options)
        }

        /// The name of each output, or "error".
        fn outputs(&self, inputs: &[&str]) -> Vec<String> {
            self.plan(inputs)
                .iter()
                .map(|job| match &job.destination {
                    Ok(Destination::Encrypted { path } | Destination::Decrypted { path, .. }) => {
                        path.file_name().unwrap().to_string_lossy().into_owned()
                    }
                    Ok(_) => "nothing".into(),
                    Err(_) => "error".into(),
                })
                .collect()
        }
    }

    #[test]
    fn directory_paths_get_their_real_name() -> anyhow::Result<()> {
        let fixture = Fixture::new(CryptDirection::Encrypt, &["my.project/Sub/"])?;
        let root = fs::canonicalize(fixture.dir.path())?;
        for input in [
            "my.project",
            "my.project/",
            "my.project//",
            "my.project/.",
            "./my.project",
            "my.project/Sub/..",
            "my.project/Sub/../",
        ] {
            let jobs = fixture.plan(&[input]);
            let Source::Tree { path: source } = &jobs[0].source else {
                panic!("{input}: {:?}", jobs[0]);
            };
            let Ok(Destination::Encrypted { path }) = &jobs[0].destination else {
                panic!("{input}: {:?}", jobs[0]);
            };
            assert_eq!(source.file_name().unwrap(), "my.project", "{input}");
            assert_eq!(path.file_name().unwrap(), "my.project.ryp", "{input}");
            assert_eq!(fs::canonicalize(parent_of(path))?, root, "{input}");
        }
        Ok(())
    }

    #[test]
    fn force_allows_encrypted_names_but_never_replaces_for_a_directory() -> anyhow::Result<()> {
        let entries = &["a.ryp", "Old.ryp/", "Photos/", "Photos.ryp", "b", "b.ryp"];
        let mut fixture = Fixture::new(CryptDirection::Encrypt, entries)?;
        for input in ["a.ryp", "Old.ryp", "Photos", "b"] {
            assert_eq!(fixture.outputs(&[input]), ["error"], "{input}");
        }
        fixture.force = true;
        assert_eq!(
            fixture.outputs(&["a.ryp", "Old.ryp", "Photos", "b"]),
            ["a.ryp.ryp", "Old.ryp.ryp", "error", "b.ryp"]
        );
        Ok(())
    }

    #[test]
    fn a_bad_input_leaves_the_others_alone() -> anyhow::Result<()> {
        let fixture = Fixture::new(CryptDirection::Encrypt, &["a", "b", "b.ryp", "Photos/"])?;
        assert_eq!(
            fixture.outputs(&["a", "missing", "b", "Photos"]),
            ["a.ryp", "error", "error", "Photos.ryp"]
        );
        Ok(())
    }

    #[test]
    fn outputs_of_a_restore_include_the_other_name() -> anyhow::Result<()> {
        let mut fixture = Fixture::new(
            CryptDirection::Decrypt,
            &["Photos.ryp", "Photos (restored).ryp", "Photos/", "a.ryp"],
        )?;
        assert_eq!(fixture.outputs(&["Photos.ryp"]), ["error"]);
        fixture.interactive = true;
        assert_eq!(fixture.outputs(&["Photos.ryp"]), ["Photos"]);
        assert_eq!(
            fixture.outputs(&["Photos.ryp", "a.ryp", "Photos (restored).ryp"]),
            ["error", "a", "error"]
        );
        fs::create_dir(fixture.dir.path().join("Photos (restored)"))?;
        assert_eq!(fixture.outputs(&["Photos.ryp"]), ["error"]);
        Ok(())
    }

    #[test]
    fn an_input_that_another_job_creates() -> anyhow::Result<()> {
        let mut fixture = Fixture::new(CryptDirection::Decrypt, &["a.ryp.ryp", "b.ryp", "c.ryp"])?;
        assert_eq!(
            fixture.outputs(&["a.ryp.ryp", "a.ryp", "b.ryp"]),
            ["error", "error", "b"]
        );
        // An existing input is only in danger with --force.
        fs::write(fixture.dir.path().join("a.ryp"), b"")?;
        assert_eq!(fixture.outputs(&["a.ryp.ryp", "a.ryp"]), ["error", "a"]);
        fixture.force = true;
        assert_eq!(fixture.outputs(&["a.ryp.ryp", "a.ryp"]), ["error", "error"]);
        Ok(())
    }

    #[test]
    fn names_that_differ_in_case() -> anyhow::Result<()> {
        let fixture = Fixture::new(CryptDirection::Decrypt, &["Data.ryp", "data.rypt"])?;
        let same = fixture.dir.path().join("DATA.RYP").exists();
        let expected = if same {
            ["error", "error"]
        } else {
            ["Data", "data"]
        };
        assert_eq!(fixture.outputs(&["Data.ryp", "data.rypt"]), expected);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn linked_parents_are_compared_by_identity() -> anyhow::Result<()> {
        let fixture = Fixture::new(CryptDirection::Encrypt, &["real/Photos/Sub/", "real/a"])?;
        std::os::unix::fs::symlink("real", fixture.dir.path().join("alias"))?;
        for inputs in [
            ["real/a", "alias/a"],
            ["real/Photos", "alias/Photos"],
            ["real/Photos", "alias/Photos/Sub"],
        ] {
            assert_eq!(fixture.outputs(&inputs), ["error", "error"], "{inputs:?}");
        }
        assert_eq!(
            fixture.outputs(&["alias/Photos", "real/a"]),
            ["Photos.ryp", "a.ryp"]
        );
        Ok(())
    }

    #[test]
    fn verification_needs_no_suffix_and_no_free_name() -> anyhow::Result<()> {
        let fixture = Fixture::new(CryptDirection::Verify, &["a", "a.ryp", "Photos/"])?;
        assert_eq!(
            fixture.outputs(&["a", "a.ryp", "a.ryp", "Photos"]),
            ["nothing", "nothing", "nothing", "error"]
        );
        Ok(())
    }

    #[test]
    fn batches() -> anyhow::Result<()> {
        let fixture = Fixture::new(CryptDirection::Encrypt, &["a", "Photos/"])?;
        let check = |inputs: &[&str], discard: bool| {
            let ui = TestUI::new();
            let result = check_batch(fixture.plan(inputs), discard, &ui);
            let errors = ui
                .printed_lines
                .borrow()
                .iter()
                .filter(|(kind, ..)| *kind == PrintType::Error)
                .count();
            (result, errors)
        };

        let (result, errors) = check(&["a", "missing"], false);
        assert_eq!((result?.len(), errors), (2, 0));

        let (result, errors) = check(&["missing"], false);
        assert!(result.unwrap_err().is::<CompositeError>());
        assert_eq!(errors, 1);

        let (result, errors) = check(&["a", "missing"], true);
        assert!(!result.unwrap_err().is::<CompositeError>());
        assert_eq!(errors, 1);

        assert!(check(&["a", "Photos"], false).0.is_ok());
        let error = check(&["a", "Photos"], true).0.unwrap_err();
        assert!(error.to_string().contains("never deletes folders"));
        Ok(())
    }
}
