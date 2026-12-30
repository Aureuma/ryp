use std::io::{ErrorKind, Read};
use std::thread;

use anyhow::{Context, bail, ensure};
use std::sync::mpsc::{Receiver, Sender, SyncSender, channel, sync_channel};

use crate::{Reader, Writer, cancel};

const NUM_CHUNKS_IN_PIPELINE: usize = 6; // 3 being worked on and 3 waiting in channels.

/// Memory for all chunks together. Normal chunks use about a tenth of it. The header of a file can ask
/// for chunks of up to 1 GiB, which then circulate in smaller numbers.
const PIPELINE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug)]
pub struct Chunk {
    pub buffer: Vec<u8>,
    pub is_last_chunk: bool,
    pub chunk_idx: u64, // Chunk consecutive number, starting from 0.
}

#[derive(Debug)]
pub struct ChunkConfig {
    pub input_chunk_asize: usize, // Additional size to reserve for input chunks
    pub output_chunk_asize: usize, // Additional size to reserve for output chunks (wrt input offset)
}

pub trait StreamConverter: Send {
    fn get_chunk_config(&self) -> ChunkConfig;
    fn convert_chunk(&mut self, chunk: Chunk) -> anyhow::Result<Chunk>;
}

/// Receives the converted data in order, on the writer thread.
pub trait Sink: Send {
    fn write_all(&mut self, data: &[u8]) -> anyhow::Result<()>;

    /// Called once, after the last chunk was read, authenticated and written. An output is only complete
    /// if this returns without an error. After a failure it is never called.
    fn finish(&mut self) -> anyhow::Result<()>;
}

/// A file or a stream.
impl Sink for Writer {
    fn write_all(&mut self, data: &[u8]) -> anyhow::Result<()> {
        Ok(std::io::Write::write_all(self, data)?)
    }

    fn finish(&mut self) -> anyhow::Result<()> {
        Ok(std::io::Write::flush(self)?)
    }
}

/// How many chunks circulate. One is enough to make progress.
fn num_chunks(chunk_bytes: usize) -> usize {
    (PIPELINE_BYTES / chunk_bytes).clamp(1, NUM_CHUNKS_IN_PIPELINE)
}

fn new_buffer(capacity: usize, len: usize) -> anyhow::Result<Vec<u8>> {
    if capacity <= PIPELINE_BYTES {
        // The system hands out zeroed memory only when it is touched, so small inputs stay cheap.
        let mut buffer = vec![0u8; capacity];
        buffer.truncate(len);
        return Ok(buffer);
    }
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(capacity)
        .with_context(|| format!("This file needs {capacity} bytes of memory for one chunk"))?;
    buffer.resize(len, 0);
    Ok(buffer)
}

/// This function reads data from input_stream, converts it using stream_converter and then writes
/// converted data to write_stream. It blocks until the data is fully read, converted and written.
///
/// To enable parallelism, we create a pipeline with reader, converter and writer threads running
/// in at the same time, passing around Chunk-s (buffers) of data. Chunk structures are passed
/// by-value, with full ownership, which removes the need for other thread synchronization
/// mechanisms, while avoiding the need to copy actual data buffers. To minimize memory allocations,
/// Chunk-s at the end of the pipeline are redirected back to beginning.
///
/// The pipeline looks like this:
///
/// |                   -----------------                -----------------------
/// |                   |  Main thread  |  <- Chunks --  |    Writer thread    |  -> Output stream
/// |                   -----------------                -----------------------
/// |                          |                                    ^
/// |                        Chunks                              Chunks
/// |                          V                                    |
/// |                   -----------------                ----------------------------------
/// | Input stream  ->  | Reader thread |  -- Chunks ->  | In-place encryption/decryption |
/// |                   -----------------                ----------------------------------
///
/// Main thread here only supplies initial Chunks to the pipeline, then redirects used Chunks back
/// to the start of the pipeline. It also calls the progress callback to notify the caller.
///
/// Returns the sink after it has finished. All threads have ended when this function returns.
pub fn convert_stream<S: Sink>(
    stream_converter: Box<dyn StreamConverter>,
    input_stream: Reader,
    sink: S,
    chunk_size: usize,
    progress_cb: &mut dyn FnMut(usize),
) -> anyhow::Result<S> {
    let config = stream_converter.get_chunk_config();
    let additional = std::cmp::max(config.input_chunk_asize, config.output_chunk_asize);
    let num_chunks = num_chunks(chunk_size + additional + 1);
    convert_with(
        num_chunks,
        stream_converter,
        input_stream,
        sink,
        chunk_size,
        progress_cb,
    )
}

fn convert_with<S: Sink>(
    num_chunks: usize,
    stream_converter: Box<dyn StreamConverter>,
    input_stream: Reader,
    mut sink: S,
    chunk_size: usize,
    progress_cb: &mut dyn FnMut(usize),
) -> anyhow::Result<S> {
    let ChunkConfig {
        input_chunk_asize,
        output_chunk_asize,
    } = stream_converter.get_chunk_config();

    let input_buffer_size = chunk_size + input_chunk_asize;
    let buffer_capacity = chunk_size + std::cmp::max(input_chunk_asize, output_chunk_asize) + 1; // +1 byte to allow reader to check Eof

    // Channels between worker threads.
    let (initial_sender, read_receiver) = channel();
    let (read_sender, codec_receiver) = sync_channel(1);
    let (codec_sender, write_receiver) = sync_channel(1);
    let (write_sender, final_receiver) = channel();

    // Create initial chunks to kickstart the pipeline.
    for chunk_idx in 0..num_chunks as u64 {
        initial_sender
            .send(Chunk {
                buffer: new_buffer(buffer_capacity, input_buffer_size)?,
                is_last_chunk: false,
                chunk_idx,
            })
            .ok();
    }

    // The scope joins every thread, also if a later one can't be started: its channels are closed then.
    let sink_ref = &mut sink;
    let join_results = thread::scope(|scope| -> anyhow::Result<_> {
        // Spawn worker threads
        let reader_thread = thread::Builder::new()
            .name("stream reader".into())
            .spawn_scoped(scope, move || {
                read_stream(input_stream, read_receiver, read_sender)
            })?;
        let codec_thread = thread::Builder::new()
            .name("encryption/decryption".into())
            .spawn_scoped(scope, move || {
                convert_chunks(stream_converter, codec_receiver, codec_sender)
            })?;
        let writer_thread = thread::Builder::new()
            .name("stream writer".into())
            .spawn_scoped(scope, move || {
                write_stream(sink_ref, write_receiver, write_sender)
            })?;

        // Wait while data flows through the pipeline, resupplying used chunks back to the reader.
        for (chunk_idx, mut chunk) in (num_chunks as u64..).zip(final_receiver) {
            // Calculate the size of the input Chunk that resulted in this output Chunk.
            let written_bytes = chunk.buffer.len() - output_chunk_asize + input_chunk_asize;

            // Reset the chunk
            chunk.buffer.resize(input_buffer_size, 0);
            assert!(chunk.buffer.capacity() >= buffer_capacity);
            chunk.chunk_idx = chunk_idx;

            // Send it back to the pipeline; ok to drop vectors if reading has stopped.
            initial_sender.send(chunk).ok();

            // Call progress callback after sending the Chunk back, to avoid slowing down the pipe.
            progress_cb(written_bytes);

            if cancel::requested() {
                break;
            }
        }

        // Propagate termination state back to the beginning of the pipeline, forcing reader to exit.
        std::mem::drop(initial_sender);

        // Wait for the threads to finish. They are guaranteed to do that because input channels are
        // all closed now.
        Ok(vec![
            (reader_thread.join(), "Reading"),
            (codec_thread.join(), "Encryption"),
            (writer_thread.join(), "Writing"),
        ])
    })?;
    ensure!(!cancel::requested(), "Interrupted");

    // Process and re-raise any errors/panics in worker threads. We expect at most one real error to
    // happen in the vast majority of cases, so just return the first one. The writer comes last, because
    // it also fails if an earlier stage did not deliver the last chunk.
    for (join_res, operation) in join_results {
        match join_res {
            Ok(thread_result) => {
                thread_result.with_context(|| format!("{} error", operation))?;
            }

            // Handle thread panic. Theoretically we can extract the message via Any::downcast
            // (payload is usually a &str or String), but it will be written to stderr by default
            // panic handler anyway, so we don't bother.
            Err(_) => bail!("{} thread panic", operation),
        }
    }

    Ok(sink)
}

fn read_stream(
    mut input_stream: Reader,
    input: Receiver<Chunk>,
    output: SyncSender<Chunk>,
) -> anyhow::Result<()> {
    let mut last_byte = None;
    for mut chunk in input {
        // Allocate space to read one more byte than the chunk size to detect EOF (final chunk).
        chunk.buffer.push(0);

        let mut read_ptr = 0;
        if let Some(last_byte) = last_byte {
            chunk.buffer[read_ptr] = last_byte;
            read_ptr += 1;
        }

        while read_ptr < chunk.buffer.len() {
            match input_stream.read(&mut chunk.buffer[read_ptr..]) {
                Ok(read_bytes) => {
                    if read_bytes > 0 {
                        // Continue reading into the buffer, adjusting the slices.
                        read_ptr += read_bytes;
                        continue;
                    } else {
                        // Reached end of stream. Send the last chunk and exit.
                        chunk.buffer.truncate(read_ptr);
                        chunk.is_last_chunk = true;
                        if output.send(chunk).is_err() {
                            return Ok(());
                        }
                        return Ok(());
                    }
                }
                Err(e) => {
                    if e.kind() == ErrorKind::Interrupted {
                        continue; // Retry when interrupted
                    }
                    return Err(e.into());
                }
            }
        }

        // Stream has more data; keep the last byte and send the chunk to the pipeline
        last_byte = chunk.buffer.pop();
        chunk.is_last_chunk = false;
        if output.send(chunk).is_err() {
            return Ok(());
        }
    }

    // NOTE: This can happen if later stages in the pipeline fail and we forcefully close incoming
    // stream of buffers. Semantically this is a successful exit.
    Ok(())
}

fn convert_chunks(
    mut stream_converter: Box<dyn StreamConverter>,
    input: Receiver<Chunk>,
    output: SyncSender<Chunk>,
) -> anyhow::Result<()> {
    for chunk in input {
        if output.send(stream_converter.convert_chunk(chunk)?).is_err() {
            return Ok(());
        }
    }
    Ok(())
}

fn write_stream(
    sink: &mut impl Sink,
    input: Receiver<Chunk>,
    output: Sender<Chunk>,
) -> anyhow::Result<()> {
    let mut is_complete = false;
    for chunk in input {
        ensure!(!is_complete, "Data after the last chunk");
        sink.write_all(&chunk.buffer)?;
        is_complete = chunk.is_last_chunk;
        if output.send(chunk).is_err() {
            return Ok(()); // Interrupted.
        }
    }
    // A closed channel alone does not mean success.
    ensure!(is_complete, "The data ended before its last chunk");
    sink.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    /// Adds two bytes to every chunk: its number, and whether it is the last one.
    struct Mark;

    impl StreamConverter for Mark {
        fn get_chunk_config(&self) -> ChunkConfig {
            ChunkConfig {
                input_chunk_asize: 0,
                output_chunk_asize: 2,
            }
        }

        fn convert_chunk(&mut self, mut chunk: Chunk) -> anyhow::Result<Chunk> {
            chunk.buffer.push(chunk.chunk_idx as u8);
            chunk.buffer.push(u8::from(chunk.is_last_chunk));
            Ok(chunk)
        }
    }

    /// Fails on one chunk.
    struct Broken(u64);

    impl StreamConverter for Broken {
        fn get_chunk_config(&self) -> ChunkConfig {
            Mark.get_chunk_config()
        }

        fn convert_chunk(&mut self, chunk: Chunk) -> anyhow::Result<Chunk> {
            ensure!(chunk.chunk_idx != self.0, "bad chunk");
            Mark.convert_chunk(chunk)
        }
    }

    #[derive(Default)]
    struct Collect {
        data: Vec<u8>,
        finished: bool,
        fail_write: bool,
        fail_finish: bool,
        delay: Duration,
    }

    impl Sink for Collect {
        fn write_all(&mut self, data: &[u8]) -> anyhow::Result<()> {
            thread::sleep(self.delay);
            ensure!(!self.fail_write, "disk full");
            assert!(!self.finished);
            self.data.extend(data);
            Ok(())
        }

        fn finish(&mut self) -> anyhow::Result<()> {
            ensure!(!self.fail_finish, "late error");
            self.finished = true;
            Ok(())
        }
    }

    /// Returns at most `step` bytes at a time, then an error if it has one.
    struct Slowly {
        data: Vec<u8>,
        step: usize,
        error: Option<&'static str>,
    }

    impl Read for Slowly {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let len = self.step.min(buffer.len()).min(self.data.len());
            if len == 0
                && let Some(error) = self.error
            {
                return Err(std::io::Error::other(error));
            }
            buffer[..len].copy_from_slice(&self.data[..len]);
            self.data.drain(..len);
            Ok(len)
        }
    }

    fn input(len: usize, step: usize) -> Reader {
        Box::new(Slowly {
            data: (0..len).map(|i| i as u8).collect(),
            step,
            error: None,
        })
    }

    fn expected(len: usize, chunk_size: usize) -> Vec<u8> {
        let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let mut chunks: Vec<&[u8]> = data.chunks(chunk_size).collect();
        if chunks.is_empty() {
            chunks.push(&[]);
        }
        let last = chunks.len() - 1;
        chunks
            .iter()
            .enumerate()
            .flat_map(|(i, chunk)| [chunk, &[i as u8, u8::from(i == last)][..]].concat())
            .collect()
    }

    fn within<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || sender.send(work()).ok());
        receiver
            .recv_timeout(Duration::from_secs(20))
            .expect("the pipeline hangs")
    }

    #[test]
    fn the_last_chunk_is_marked_for_every_length_and_number_of_chunks() {
        for num_chunks in 1..=NUM_CHUNKS_IN_PIPELINE {
            for len in [0, 1, 7, 8, 9, 16, 17, 100] {
                for step in [1, 3, 1000] {
                    let mut total = 0;
                    let sink = convert_with(
                        num_chunks,
                        Box::new(Mark),
                        input(len, step),
                        Collect::default(),
                        8,
                        &mut |bytes| total += bytes,
                    )
                    .unwrap();
                    assert!(sink.finished);
                    assert_eq!(sink.data, expected(len, 8), "{num_chunks} {len} {step}");
                    assert_eq!(total, len);
                }
            }
        }
    }

    #[test]
    fn a_slow_sink_loses_nothing() {
        let sink = Collect {
            delay: Duration::from_millis(1),
            ..Default::default()
        };
        let sink = convert_stream(Box::new(Mark), input(500, 9), sink, 8, &mut |_| ()).unwrap();
        assert_eq!(sink.data, expected(500, 8));
    }

    fn error_of(converter: Box<dyn StreamConverter>, input: Reader, sink: Collect) -> String {
        within(move || {
            let result = convert_stream(converter, input, sink, 8, &mut |_| ());
            format!("{:#}", result.err().expect("it must fail"))
        })
    }

    #[test]
    fn every_failure_is_reported_and_ends_all_threads() {
        let writing = Collect {
            fail_write: true,
            ..Default::default()
        };
        assert_eq!(
            error_of(Box::new(Mark), input(1000, 5), writing),
            "Writing error: disk full"
        );
        let finishing = Collect {
            fail_finish: true,
            ..Default::default()
        };
        assert_eq!(
            error_of(Box::new(Mark), input(20, 5), finishing),
            "Writing error: late error"
        );
        for chunk in [0, 1, 100] {
            assert_eq!(
                error_of(Box::new(Broken(chunk)), input(1000, 5), Collect::default()),
                "Encryption error: bad chunk"
            );
        }
        for len in [0, 8, 20] {
            let failing = Slowly {
                data: vec![1; len],
                step: 3,
                error: Some("unreadable"),
            };
            assert_eq!(
                error_of(Box::new(Mark), Box::new(failing), Collect::default()),
                "Reading error: unreadable"
            );
        }
    }

    #[test]
    fn a_closed_channel_without_the_last_chunk_is_an_error() {
        let (chunks, input) = sync_channel(1);
        let (output, _keep) = channel();
        chunks
            .send(Chunk {
                buffer: vec![1],
                is_last_chunk: false,
                chunk_idx: 0,
            })
            .unwrap();
        drop(chunks);
        let mut sink = Collect::default();
        assert!(write_stream(&mut sink, input, output).is_err());
        assert!(!sink.finished);
    }

    #[test]
    fn large_chunks_circulate_in_smaller_numbers() {
        let mib = 1024 * 1024;
        for (chunk, count) in [
            (1, 6),
            (mib, 6),
            (12 * mib, 5),
            (40 * mib, 1),
            (1024 * mib, 1),
        ] {
            assert_eq!(num_chunks(chunk), count, "{chunk}");
        }
        let buffer = new_buffer(PIPELINE_BYTES + 1, PIPELINE_BYTES).unwrap();
        assert_eq!(buffer.len(), PIPELINE_BYTES);
        assert!(new_buffer(isize::MAX as usize, 1).is_err());
    }
}
