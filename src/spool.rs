//! Reading Odoo's answers ahead of slow clients ("proxy buffering").
//!
//! An Odoo worker (or gevent greenlet) stays busy until its answer is fully sent. Without
//! buffering, a 300 MB export going to a phone on a weak connection ties that worker up for
//! minutes. The spool reads Odoo's answer as fast as Odoo writes it and hands it to the
//! client at the client's pace: up to [`MEM_LIMIT`] per answer in memory, the rest in an
//! unlinked temporary file in `<state_dir>/spool` (gone when the answer is done, or when
//! Janus stops, even if it crashes).
//!
//! Chunks are passed on as soon as they arrive, so streamed answers (bus polling, progress
//! output) aren't delayed. When a cap is reached ([`FILE_LIMIT`] per answer, [`DISK_LIMIT`]
//! in all) or the disk fails, it falls back to what it did without the spool: reading from
//! Odoo only as fast as the client takes it.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::stream;
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use tokio::sync::Notify;
use tracing::warn;

use crate::body::{Body, BoxError};

/// Per answer, kept in memory before spilling to disk.
pub const MEM_LIMIT: usize = 1 << 20;
/// Per answer, on disk.
pub const FILE_LIMIT: u64 = 1 << 30;
/// All answers together, on disk.
pub const DISK_LIMIT: u64 = 8 << 30;
/// Answers known to be smaller go straight through (socket buffers cover them).
pub const MIN_SIZE: u64 = 64 << 10;
const READ_CHUNK: u64 = 256 << 10;

/// The spool's directory under the state dir.
pub const DIR: &str = "spool";

/// Shared by all answers: where to spill, and how much is on disk.
#[derive(Default)]
pub struct Spooler {
    dir: Mutex<Option<PathBuf>>,
    on_disk: AtomicU64,
    /// Answers that spilled to disk, and the bytes they wrote there (for `/metrics`).
    pub spilled: AtomicU64,
    pub spilled_bytes: AtomicU64,
}

impl Spooler {
    /// Spill into `dir` from now on (created if missing; leftovers removed).
    pub fn set_dir(&self, dir: &Path) {
        use std::os::unix::fs::DirBuilderExt;
        if let Err(e) = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
        {
            warn!(dir = %dir.display(), error = %e, "can't create the spool dir; slow clients will hold Odoo up");
            return;
        }
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let _ = std::fs::remove_file(e.path());
            }
        }
        *self.dir.lock().expect("not poisoned") = Some(dir.to_owned());
    }

    pub fn on_disk(&self) -> u64 {
        self.on_disk.load(Relaxed)
    }

    fn temp_file(&self) -> std::io::Result<File> {
        let dir = self.dir.lock().expect("not poisoned").clone();
        let Some(dir) = dir else {
            return Err(std::io::Error::other("no spool dir"));
        };
        let n: u64 = rand_u64();
        let path = dir.join(format!("{n:016x}"));
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        let _ = std::fs::remove_file(&path); // unlinked: freed when closed
        Ok(f)
    }

    /// Wraps an answer's body: read ahead of the client from now on.
    pub fn wrap(self: &Arc<Self>, body: Body) -> Body {
        let shared = Arc::new(Shared::default());
        tokio::spawn(fill(self.clone(), shared.clone(), body));
        let reader = Reader {
            shared,
            spooler: self.clone(),
        };
        StreamBody::new(stream::unfold(reader, |r| async move {
            let item = r.next().await?;
            Some((item.map(Frame::data), r))
        }))
        .boxed()
    }
}

fn rand_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64,
    );
    h.finish()
}

#[derive(Default)]
struct State {
    /// Data not yet taken by the client that comes before any unread file data.
    mem: VecDeque<Bytes>,
    mem_len: usize,
    file: Option<Arc<File>>,
    /// Bytes in the file, and how far the client has read.
    written: u64,
    read: u64,
    /// The disk can't take more (cap or error): wait for the client instead.
    no_disk: bool,
    done: bool,
    failed: Option<String>,
    /// The client went away.
    closed: bool,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    /// Wakes the client when data arrives, and the filler when the client took some.
    changed: Notify,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().expect("not poisoned")
    }
}

/// Reads Odoo's answer into the spool.
async fn fill(spooler: Arc<Spooler>, shared: Arc<Shared>, mut body: Body) {
    loop {
        let frame = match body.frame().await {
            None => break,
            Some(Ok(f)) => f,
            Some(Err(e)) => {
                shared.lock().failed = Some(e.to_string());
                shared.changed.notify_waiters();
                return;
            }
        };
        let Ok(data) = frame.into_data() else {
            continue;
        }; // trailers: Odoo sends none
        if data.is_empty() {
            continue;
        }
        if !put(&spooler, &shared, data).await {
            return; // the client went away: dropping the body closes Odoo's answer
        }
    }
    shared.lock().done = true;
    shared.changed.notify_waiters();
}

/// Places one chunk: memory if nothing is waiting in the file and it fits, else the file,
/// else waits for the client. False if the client went away.
async fn put(spooler: &Spooler, shared: &Shared, data: Bytes) -> bool {
    loop {
        let notified = shared.changed.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let (file, offset) = {
            let mut s = shared.lock();
            if s.closed {
                return false;
            }
            let file_unread = s.written - s.read;
            if file_unread == 0 && (s.mem_len + data.len() <= MEM_LIMIT || s.mem_len == 0) {
                s.mem_len += data.len();
                s.mem.push_back(data);
                drop(s);
                shared.changed.notify_waiters();
                return true;
            }
            let room = !s.no_disk
                && s.written + data.len() as u64 <= FILE_LIMIT
                && spooler.on_disk() + data.len() as u64 <= DISK_LIMIT;
            if !room {
                None
            } else {
                if s.file.is_none() {
                    match spooler.temp_file() {
                        Ok(f) => {
                            s.file = Some(Arc::new(f));
                            spooler.spilled.fetch_add(1, Relaxed);
                        }
                        Err(_) => s.no_disk = true,
                    }
                }
                s.file.clone().map(|f| (f, s.written))
            }
        }
        .unzip();
        if let (Some(file), Some(offset)) = (file, offset) {
            let n = data.len() as u64;
            let chunk = data.clone();
            let wrote = tokio::task::spawn_blocking(move || file.write_all_at(&chunk, offset))
                .await
                .map_err(std::io::Error::other)
                .and_then(|r| r);
            let mut s = shared.lock();
            match wrote {
                Ok(()) => {
                    if s.closed {
                        return false; // the client's gone; its Drop already settled on_disk
                    }
                    s.written += n;
                    spooler.on_disk.fetch_add(n, Relaxed);
                    spooler.spilled_bytes.fetch_add(n, Relaxed);
                    drop(s);
                    shared.changed.notify_waiters();
                    return true;
                }
                Err(e) => {
                    if !s.no_disk {
                        warn!(error = %e, "can't write to the spool dir; slow clients will hold Odoo up");
                    }
                    s.no_disk = true;
                    continue; // try again: memory once the client has read the file
                }
            }
        }
        notified.await; // wait for the client to take some
    }
}

struct Reader {
    shared: Arc<Shared>,
    spooler: Arc<Spooler>,
}

impl Reader {
    async fn next(&self) -> Option<Result<Bytes, BoxError>> {
        loop {
            let notified = self.shared.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let step = {
                let mut s = self.shared.lock();
                if let Some(b) = s.mem.pop_front() {
                    s.mem_len -= b.len();
                    Err(Some(Ok(b)))
                } else if s.read < s.written {
                    let file = s.file.clone().expect("file data has a file");
                    Ok(Some((file, s.read, (s.written - s.read).min(READ_CHUNK))))
                } else if let Some(e) = &s.failed {
                    Err(Some(Err(e.clone().into())))
                } else if s.done {
                    Err(None)
                } else {
                    Ok(None)
                }
            };
            let (file, offset, len) = match step {
                Err(answer) => {
                    self.shared.changed.notify_waiters();
                    return answer;
                }
                Ok(None) => {
                    notified.await;
                    continue;
                }
                Ok(Some(read)) => read,
            };
            let got = tokio::task::spawn_blocking(move || {
                let mut buf = vec![0; len as usize];
                file.read_exact_at(&mut buf, offset).map(|()| buf)
            })
            .await;
            return match got {
                Ok(Ok(buf)) => {
                    self.shared.lock().read += len;
                    self.shared.changed.notify_waiters();
                    Some(Ok(Bytes::from(buf)))
                }
                Ok(Err(e)) => Some(Err(e.into())),
                Err(e) => Some(Err(e.into())),
            };
        }
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        let mut s = self.shared.lock();
        s.closed = true;
        self.spooler.on_disk.fetch_sub(s.written, Relaxed);
        s.written = 0; // counted once
        s.read = 0;
        s.file = None;
        drop(s);
        self.shared.changed.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn source(chunks: usize, size: usize) -> (Body, Arc<AtomicU64>) {
        let sent = Arc::new(AtomicU64::new(0));
        let s = sent.clone();
        let st = stream::iter((0..chunks).map(move |i| {
            s.fetch_add(size as u64, Relaxed);
            Ok::<_, BoxError>(Frame::data(Bytes::from(vec![(i % 251) as u8; size])))
        }));
        (StreamBody::new(st).boxed(), sent)
    }

    async fn drain(body: Body) -> Vec<u8> {
        body.collect().await.unwrap().to_bytes().to_vec()
    }

    fn expected(chunks: usize, size: usize) -> Vec<u8> {
        (0..chunks)
            .flat_map(|i| vec![(i % 251) as u8; size])
            .collect()
    }

    #[tokio::test]
    async fn reads_ahead_of_a_slow_client_through_the_disk() {
        let dir = std::env::temp_dir().join(format!("janus-spool-{}", std::process::id()));
        let sp = Arc::new(Spooler::default());
        sp.set_dir(&dir);
        let (src, sent) = source(80, 64 << 10); // 5 MiB
        let body = sp.wrap(src);
        // Nobody reads yet: Odoo's answer is still taken in full.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(sent.load(Relaxed), 80 * (64 << 10));
        assert_eq!(sp.spilled.load(Relaxed), 1);
        assert!(
            sp.on_disk() >= 4 << 20,
            "past 1 MiB on disk: {}",
            sp.on_disk()
        );
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "file unlinked");
        assert_eq!(drain(body).await, expected(80, 64 << 10), "in order");
        assert_eq!(sp.on_disk(), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn without_a_disk_it_waits_for_the_client() {
        let sp = Arc::new(Spooler::default()); // no dir
        let (src, sent) = source(80, 64 << 10);
        let body = sp.wrap(src);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let n = sent.load(Relaxed);
        assert!(
            n <= (MEM_LIMIT + (64 << 10) * 2) as u64,
            "stopped near 1 MiB: {n}"
        );
        assert_eq!(drain(body).await, expected(80, 64 << 10));
    }

    #[tokio::test]
    async fn small_answers_and_errors() {
        let sp = Arc::new(Spooler::default());
        let (src, _) = source(3, 10);
        assert_eq!(drain(sp.wrap(src)).await, expected(3, 10));
        let bad = StreamBody::new(stream::iter(vec![
            Ok::<_, BoxError>(Frame::data(Bytes::from_static(b"abc"))),
            Err("odoo went away".into()),
        ]))
        .boxed();
        let mut body = sp.wrap(bad);
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            "abc"
        );
        assert!(
            body.frame().await.unwrap().is_err(),
            "the error reaches the client"
        );
    }
}
