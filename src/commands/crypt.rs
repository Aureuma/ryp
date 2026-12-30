use std::path::{Path, PathBuf};

use anyhow::{Context, anyhow, bail, ensure};

use crate::commands::plan::restored_path;
use crate::commands::{
    CryptDirectionOpts, CryptOptions, DecryptOptions, Destination, EncryptOptions,
    InputCleanupPolicy, Job, Source,
};
use crate::errors::CompositeError;
use crate::header_crypto::{DecryptedHeader, decrypt_header, encrypt_header};
use crate::header_io::{read_header, write_header};
use crate::io_streams::{InputStream, Original};
use crate::output::{Publish, StagedFile, StagedTree, Target};
use crate::platform;
use crate::progress::{self, ProgressPrinter};
use crate::proto::ryp::PayloadKind;
use crate::stream_pipeline::{Sink, convert_stream};
use crate::tree::decode::TreeDecoder;
use crate::tree::encode::TreeReader;
use crate::tree::name::printable;
use crate::tree::policy::Policy;
use crate::tree::restore::RestoreSink;
use crate::tree::walk::Walker;
use crate::tree::{Discard, LIMITS, TreeSink, TreeStats};
use crate::ui::UI;
use crate::{Reader, Writer, cancel};

/// INTERNALS.md has the measurements behind both numbers.
const ENCRYPT_WORKERS: usize = 4;
const RESTORE_WORKERS: usize = if cfg!(target_os = "macos") { 4 } else { 0 };

/// A regular file that may be deleted after its job has succeeded.
struct Removable {
    original: Original,
    /// What replaces it.
    output: PathBuf,
}

pub fn crypt_streams(
    jobs: Vec<Job>,
    opts: &CryptOptions,
    direction: &CryptDirectionOpts,
    ui: &dyn UI,
) -> anyhow::Result<()> {
    let total = jobs.len();
    let discards = matches!(opts.input_cleanup_policy, InputCleanupPolicy::DeleteFiles);
    if let CryptDirectionOpts::Decrypt(credentials) = direction
        && discards
        && total > 1
    {
        authenticate_all(&jobs, opts, credentials, ui)?;
    }

    let mut removables = vec![];
    let mut errors = vec![];
    for (index, job) in jobs.into_iter().enumerate() {
        let runner = Runner {
            opts,
            ui,
            index,
            total,
        };
        let result = match direction {
            CryptDirectionOpts::Encrypt(credential) => runner.encrypt(job, credential),
            CryptDirectionOpts::Decrypt(credentials) | CryptDirectionOpts::Verify(credentials) => {
                runner.decrypt(job, credentials)
            }
        };
        match result {
            Ok(removable) => removables.extend(removable),
            Err(err) => {
                ui.print_error(&err).ok();
                errors.push(err);
            }
        }
        ui.println(0, "")?;

        if cancel::requested() {
            // Neither the remaining inputs nor any deletion.
            if errors.is_empty() {
                let err = anyhow!(
                    "Interrupted after an output was complete. The rest was skipped and all original files are kept"
                );
                ui.print_error(&err).ok();
                errors.push(err);
            }
            return Err(CompositeError { errors }.into());
        }
    }

    remove_inputs(removables, total, opts, ui, &mut errors)?;
    if errors.is_empty() {
        Ok(())
    } else {
        Err(CompositeError { errors }.into())
    }
}

fn remove_inputs(
    removables: Vec<Removable>,
    total: usize,
    opts: &CryptOptions,
    ui: &dyn UI,
    errors: &mut Vec<anyhow::Error>,
) -> anyhow::Result<()> {
    if removables.is_empty() {
        return Ok(());
    }
    let should_remove = match opts.input_cleanup_policy {
        InputCleanupPolicy::KeepFiles => false,
        InputCleanupPolicy::DeleteFiles => true,
        InputCleanupPolicy::PromptUser => {
            // Everything is complete, so Ctrl-C can end the program and nothing is deleted.
            cancel::stop_listening();
            if removables.len() < total {
                ui.println(
                    0,
                    "Only these files can be removed. Folders, their archives and failed inputs are kept.",
                )?;
                for removable in &removables {
                    ui.println(0, &format!("   {}", show(removable.original.path())))?;
                }
            }
            ui.read_prompt_bool(0, "Remove original file(s)?", false)?
                .unwrap_or(false) // By default keep files
        }
    };
    if should_remove {
        for removable in removables {
            if cancel::requested() {
                bail!("Interrupted. The remaining original files are kept");
            }
            if let Err(err) = removable.original.delete(&removable.output) {
                ui.print_error(&err).ok();
                errors.push(err);
            }
        }
    }
    Ok(())
}

/// `--discard-inputs` with several files: nothing is written or deleted unless all of them can be
/// opened and none contains a folder. Every job checks its file again when it runs.
fn authenticate_all(
    jobs: &[Job],
    opts: &CryptOptions,
    credentials: &DecryptOptions,
    ui: &dyn UI,
) -> anyhow::Result<()> {
    let mut errors = vec![];
    for job in jobs {
        let Source::Bytes(InputStream::File { path }) = &job.source else {
            continue;
        };
        let input = InputStream::File { path: path.clone() };
        // A named pipe could only be read once.
        let regular = std::fs::metadata(path).map_or(true, |metadata| metadata.is_file());
        let result = if regular {
            input.open(opts.force)
        } else {
            Err(anyhow!("Not a regular file"))
        };
        let result = result
            .and_then(|(mut reader, _)| open_header(&mut reader, credentials))
            .and_then(|(header, _)| refuse_discarding(&header));
        if let Err(err) = result {
            let err = err.context(show(path));
            ui.print_error(&err).ok();
            errors.push(err);
        }
    }
    if errors.is_empty() {
        return Ok(());
    }
    ui.println(-1, "Nothing was decrypted, because --discard-inputs (-D) needs every input to be a file that can be decrypted.")?;
    Err(CompositeError { errors }.into())
}

fn refuse_discarding(header: &DecryptedHeader) -> anyhow::Result<()> {
    ensure!(
        header.payload_kind == PayloadKind::RawBytes,
        "This file contains a folder. ryp never deletes the archive of a folder, so --discard-inputs (-D) can't be used here."
    );
    Ok(())
}

fn open_header(
    input: &mut Reader,
    credentials: &DecryptOptions,
) -> anyhow::Result<(DecryptedHeader, usize)> {
    let (header, bytes) = read_header(input)?;
    Ok((decrypt_header(&header, credentials)?, bytes))
}

fn show(path: &Path) -> String {
    printable(path.as_os_str())
}

/// Nothing but a signal ends the wait for a named pipe, so Ctrl-C ends the program at once. An unfinished
/// output then stays behind.
fn stop_listening_if_input_can_block(path: &Path) {
    if input_can_block(path) {
        cancel::stop_listening();
    }
}

fn input_can_block(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| !metadata.is_file() && !metadata.is_dir())
}

/// The file that a job makes, if any.
fn saved_as(destination: &Destination) -> Option<PathBuf> {
    match destination {
        Destination::Encrypted { path } | Destination::Decrypted { path, .. } => Some(path.clone()),
        Destination::Stdout(_) | Destination::Nothing => None,
    }
}

/// Where converted bytes go: a stream, or a file that appears only when it is complete.
enum Output {
    Stream(Writer),
    File(StagedFile, Publish),
}

impl Output {
    fn stage(input: &Path, path: &Path, how: Publish) -> anyhow::Result<Output> {
        let target = Target::open(path)?;
        ensure!(
            how == Publish::ReplaceFile || !target.exists()?,
            "Error creating '{}': File exists",
            show(path)
        );
        if !input_can_block(input) {
            cancel::listen();
        }
        Ok(Output::File(StagedFile::create(target)?, how))
    }

    fn writer(&mut self) -> anyhow::Result<Writer> {
        Ok(match self {
            Output::Stream(writer) => std::mem::replace(writer, Box::new(std::io::sink())),
            Output::File(file, _) => Box::new(file.file()?),
        })
    }

    /// Publishes a file if the pipeline has returned without an error, and deletes it otherwise.
    fn settle(self, converted: anyhow::Result<Writer>, ui: &dyn UI) -> anyhow::Result<()> {
        // Closes the handle of the pipeline, which Windows requires.
        let converted = converted.map(drop);
        match (self, converted) {
            (Output::Stream(_), converted) => converted,
            (Output::File(file, how), Ok(())) => file.publish(how),
            (Output::File(file, _), Err(error)) => {
                file.discard().or_else(|left| ui.print_error(&left)).ok();
                Err(error)
            }
        }
    }
}

/// Counts the bytes of a file that is only verified.
struct Count(u64);

impl Sink for Count {
    fn write_all(&mut self, data: &[u8]) -> anyhow::Result<()> {
        self.0 += data.len() as u64;
        Ok(())
    }

    fn finish(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Feeds decrypted bytes to the parser of directory records.
struct TreeOutput<S: TreeSink> {
    decoder: TreeDecoder<S>,
    stats: TreeStats,
}

impl<S: TreeSink> TreeOutput<S> {
    fn new(sink: S) -> Self {
        TreeOutput {
            decoder: TreeDecoder::new(sink, LIMITS),
            stats: TreeStats::default(),
        }
    }
}

impl<S: TreeSink> Sink for TreeOutput<S> {
    fn write_all(&mut self, data: &[u8]) -> anyhow::Result<()> {
        self.decoder.push(data)
    }

    fn finish(&mut self) -> anyhow::Result<()> {
        self.stats = self.decoder.finish()?;
        Ok(())
    }
}

/// Runs one job. A result without a file to remove means that the input is always kept.
struct Runner<'a> {
    opts: &'a CryptOptions,
    ui: &'a dyn UI,
    index: usize,
    total: usize,
}

impl Runner<'_> {
    fn print_header(
        &self,
        printer: &mut ProgressPrinter,
        input: &Path,
        destination: Option<&Destination>,
    ) {
        if let Some(Destination::Nothing) = destination {
            // One input is named in the final line, or in the error.
            if self.total > 1 {
                let line = format!("{} ({}/{})", show(input), self.index + 1, self.total);
                self.ui.println(0, &line).ok();
            }
            return;
        }
        let output = destination.map(|destination| match destination {
            Destination::Stdout(output) => output.path(),
            Destination::Encrypted { path } | Destination::Decrypted { path, .. } => path,
            Destination::Nothing => unreachable!("handled above"),
        });
        printer.print_file_header(input, output, self.index, self.total);
    }

    /// `--force` replaces single files. Whether it may do so is checked again when the name is taken.
    fn file_publication(&self) -> Publish {
        if self.opts.force {
            Publish::ReplaceFile
        } else {
            Publish::NoReplace
        }
    }

    fn encrypt(&self, job: Job, opts: &EncryptOptions) -> anyhow::Result<Option<Removable>> {
        match job.source {
            Source::Bytes(input) => self.encrypt_file(input, job.destination, opts),
            Source::Tree { path } => {
                let Destination::Encrypted { path: archive } = job.destination? else {
                    unreachable!("the plan gives a folder the name of its archive")
                };
                self.encrypt_tree(&path, &archive, opts)?;
                Ok(None)
            }
        }
    }

    fn encrypt_file(
        &self,
        input: InputStream,
        destination: anyhow::Result<Destination>,
        opts: &EncryptOptions,
    ) -> anyhow::Result<Option<Removable>> {
        let mut printer = ProgressPrinter::new(self.ui);
        let path = input.path().to_path_buf();
        self.print_header(&mut printer, &path, destination.as_ref().ok());
        let destination = destination?;

        stop_listening_if_input_can_block(&path);
        let (input, size, original) = input.open_original(self.opts.force)?;
        printer.set_filesize(size);
        let saved_as = saved_as(&destination);
        let mut output = match destination {
            Destination::Stdout(output) => Output::Stream(output.open(self.opts.force)?),
            Destination::Encrypted { path: archive } => {
                Output::stage(&path, &archive, self.file_publication())?
            }
            _ => unreachable!("not a destination of an encryption"),
        };

        let (header, codec, chunk_size) = encrypt_header(opts, PayloadKind::RawBytes)?;
        let mut writer = output.writer()?;
        write_header(&mut writer, &header)?;
        let converted = convert_stream(codec, input, writer, chunk_size, &mut |bytes| {
            printer.print_progress(bytes)
        });
        output.settle(converted, self.ui)?;
        self.removable(original, saved_as)
    }

    /// The input that may be deleted after a successful job.
    fn removable(
        &self,
        original: Option<Original>,
        output: Option<PathBuf>,
    ) -> anyhow::Result<Option<Removable>> {
        let (Some(mut original), Some(output)) = (original, output) else {
            return Ok(None);
        };
        if original.can_block() {
            // A named pipe always changes, and there is no content to delete.
            return Ok(None);
        }
        if original.is_unchanged()? {
            return Ok(Some(Removable { original, output }));
        }
        let message = format!(
            "'{}' changed while it was read, so '{}' can contain a mixture. The original is kept. Run ryp again when no program writes to it",
            show(original.path()),
            show(&output)
        );
        ensure!(
            !matches!(
                self.opts.input_cleanup_policy,
                InputCleanupPolicy::DeleteFiles
            ),
            message
        );
        self.ui.println(-1, &format!("Warning: {message}."))?;
        Ok(None)
    }

    fn encrypt_tree(
        &self,
        path: &Path,
        archive: &Path,
        opts: &EncryptOptions,
    ) -> anyhow::Result<()> {
        let mut printer = ProgressPrinter::new(self.ui);
        printer.print_tree_encryption_header(path, archive, self.index, self.total);

        let source = Target::open(path)?;
        let root = platform::open_child_dir(&source.parent, &source.name)
            .with_context(|| format!("Error opening '{}'", show(path)))?;
        let target = Target::open(archive)?;
        let stage_parent = platform::stamp_dir(&target.parent)?.id;
        drop(target);
        let mut output = Output::stage(path, archive, Publish::NoReplace)?;
        let walker = Walker::new(root, path, LIMITS, Some(stage_parent))?;
        let (reader, encoded) = TreeReader::new(walker, Policy::new(ENCRYPT_WORKERS))?;

        let (header, codec, chunk_size) = encrypt_header(opts, PayloadKind::DirectoryV1)?;
        let mut writer = output.writer()?;
        write_header(&mut writer, &header)?;
        let converted = convert_stream(codec, Box::new(reader), writer, chunk_size, &mut |bytes| {
            printer.print_progress(bytes)
        });
        output.settle(converted, self.ui)?;

        let encoded = *encoded.lock().unwrap();
        printer.finish(&progress::encrypted_summary(&encoded.stats));
        if encoded.files_with_extra_streams > 0 {
            self.ui.println(
                -1,
                &format!(
                    "Warning: ryp keeps only the normal content of files. Files that also have a resource fork or alternate data streams: {}",
                    encoded.files_with_extra_streams
                ),
            )?;
        }
        Ok(())
    }

    fn decrypt(&self, job: Job, opts: &DecryptOptions) -> anyhow::Result<Option<Removable>> {
        let Source::Bytes(input) = job.source else {
            unreachable!("the plan never decrypts a folder")
        };
        let mut printer = ProgressPrinter::new(self.ui);
        let is_stream = !matches!(input, InputStream::File { .. })
            || matches!(job.destination, Ok(Destination::Stdout(_)));
        let path = input.path().to_path_buf();
        if job.destination.is_err() {
            self.print_header(&mut printer, &path, None);
        }
        let destination = job.destination?;

        stop_listening_if_input_can_block(&path);
        // Nothing is created before the header is authenticated and tells what to create.
        let mut original = None;
        let saved_as = saved_as(&destination);
        let opened = input
            .open_original(self.opts.force)
            .and_then(|(mut input, size, opened)| {
                original = opened;
                printer.set_filesize(size);
                let (header, bytes) = open_header(&mut input, opts)?;
                Ok((input, header, bytes))
            });
        let (input, header, header_bytes) = match opened {
            Ok(opened) => opened,
            Err(err) => {
                self.print_header(&mut printer, &path, Some(&destination));
                return Err(err);
            }
        };

        match header.payload_kind {
            PayloadKind::RawBytes => {
                self.print_header(&mut printer, &path, Some(&destination));
                printer.print_progress(header_bytes);
                self.decrypt_file(printer, &path, input, header, destination)?;
                self.removable(original, saved_as)
            }
            PayloadKind::DirectoryV1 => {
                ensure!(
                    !is_stream,
                    "This stream contains a folder. Folders can't be used with -s or standard input. Save it as a file and give its name, for example: ryp -d Folder.ryp"
                );
                self.decrypt_tree(printer, &path, input, header, header_bytes, destination)?;
                Ok(None)
            }
        }
    }

    fn decrypt_file(
        &self,
        mut printer: ProgressPrinter,
        path: &Path,
        input: Reader,
        header: DecryptedHeader,
        destination: Destination,
    ) -> anyhow::Result<()> {
        let mut output = match destination {
            Destination::Stdout(output) => Output::Stream(output.open(self.opts.force)?),
            Destination::Decrypted { path: plain, .. } => {
                Output::stage(path, &plain, self.file_publication())?
            }
            Destination::Nothing => {
                let count = convert_stream(
                    header.codec,
                    input,
                    Count(0),
                    header.chunk_size,
                    &mut |bytes| printer.print_progress(bytes),
                )?;
                printer.finish(&progress::verified_file_summary(path, count.0));
                return Ok(());
            }
            Destination::Encrypted { .. } => unreachable!("not a destination of a decryption"),
        };
        let writer = output.writer()?;
        let converted = convert_stream(
            header.codec,
            input,
            writer,
            header.chunk_size,
            &mut |bytes| printer.print_progress(bytes),
        );
        output.settle(converted, self.ui)
    }

    fn decrypt_tree(
        &self,
        mut printer: ProgressPrinter,
        archive: &Path,
        input: Reader,
        header: DecryptedHeader,
        header_bytes: usize,
        destination: Destination,
    ) -> anyhow::Result<()> {
        if matches!(
            self.opts.input_cleanup_policy,
            InputCleanupPolicy::DeleteFiles
        ) {
            refuse_discarding(&header)?;
        }
        let (path, explicit) = match destination {
            Destination::Decrypted { path, explicit } => (path, explicit),
            Destination::Nothing => {
                self.print_header(&mut printer, archive, Some(&Destination::Nothing));
                printer.print_progress(header_bytes);
                let output = convert_stream(
                    header.codec,
                    input,
                    TreeOutput::new(Discard),
                    header.chunk_size,
                    &mut |bytes| printer.print_progress(bytes),
                )?;
                printer.finish(&progress::verified_summary(&output.stats));
                return Ok(());
            }
            _ => unreachable!("only a stream has another destination"),
        };

        let (target, renamed) = self.choose_folder(archive, path, explicit)?;
        printer.print_tree_restore_header(archive, &target.path, self.index, self.total);
        if let Some(advice) = sync_warning(&target.path) {
            self.ui.println(-1, &advice)?;
        }
        printer.print_progress(header_bytes);

        if !input_can_block(archive) {
            cancel::listen();
        }
        let stage = StagedTree::create(target)?;
        let sink = RestoreSink::new(stage.root()?, Policy::new(RESTORE_WORKERS));
        let converted = convert_stream(
            header.codec,
            input,
            TreeOutput::new(sink),
            header.chunk_size,
            &mut |bytes| printer.print_progress(bytes),
        )
        .map(|output| output.stats);
        // The sink has closed every handle in the folder, which Windows requires for the rename.
        let stats = match converted {
            Ok(stats) => stats,
            Err(error) => {
                stage
                    .discard()
                    .or_else(|left| self.ui.print_error(&left))
                    .ok();
                return Err(error);
            }
        };
        stage.publish()?;
        printer.finish(&progress::restored_summary(&stats, renamed));
        Ok(())
    }

    /// A folder never replaces or joins anything. Only a person at a terminal gets another name. Then
    /// the second value tells what has the first name.
    fn choose_folder(
        &self,
        archive: &Path,
        path: PathBuf,
        explicit: bool,
    ) -> anyhow::Result<(Target, Option<&'static str>)> {
        let target = Target::open(&path)?;
        if !target.exists()? {
            return Ok((target, None));
        }
        let taken_by = if path.is_dir() { "folder" } else { "file" };
        if self.opts.interactive && !explicit {
            let target = Target::open(&restored_path(&path))?;
            if !target.exists()? {
                return Ok((target, Some(taken_by)));
            }
        }
        let mut other = path.clone().into_os_string();
        other.push(" 2");
        bail!(
            "Error creating '{}': This name is already in use, and a restored folder never replaces anything. Choose another name, for example: ryp -d -o \"{}\" \"{}\"",
            show(&path),
            printable(&other),
            show(archive)
        )
    }
}

/// Unfinished plaintext is written beside its final place. Tells the user if that is a folder which a
/// sync service uploads.
fn sync_warning(target: &Path) -> Option<String> {
    let parent = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    let parent = std::fs::canonicalize(parent.unwrap_or(Path::new("."))).ok()?;
    let synced = parent.components().any(|part| {
        let part = part.as_os_str().to_string_lossy();
        [
            "Mobile Documents",
            "CloudStorage",
            "Dropbox",
            "Google Drive",
        ]
        .contains(&&*part)
            || part.starts_with("OneDrive")
    });
    synced.then(|| {
        let name = target.file_name().unwrap_or_default();
        format!(
            "Warning: a sync service may upload the decrypted folder, also while it is being restored. To keep it on this computer, stop and use: -o \"$HOME/{}\"",
            printable(name)
        )
    })
}
