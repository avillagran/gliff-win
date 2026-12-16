//! Windows clipboard bridge joining Win32 clipboard (`HWND_MESSAGE` +
//! `AddClipboardFormatListener` + delayed rendering) to Gliff's
//! `gliff_transport::clipboard::Transfers`.
//!
//! Supported formats:
//! - UTF-8 text (`text/plain;charset=utf-8`, `text/plain`) <-> `CF_UNICODETEXT`
//! - PNG images (`image/png`) <-> registered `"PNG"` clipboard format
//! - Files (`text/uri-list`) <-> `CF_HDROP` (using `gliff_transport`'s disk spool)

use std::cell::{Cell, RefCell};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc as std_mpsc;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::{mpsc, OnceCell};

use gliff_proto::clipboard::{forwardable_mimes, local_mimes_for_offer, resolve_mime, MAX_ITEM};
use gliff_proto::{ClipboardFile, ClipboardItem, ClipboardMsg};
use gliff_transport::clipboard::files::{
    fetch_files, list_files, open_source, retire, LocalFiles, Spool,
};
use gliff_transport::clipboard::progress::{describe_files, describe_mime, Jobs};
use gliff_transport::clipboard::{ChunkSink, ChunkSource, Event, TransferError, Transfers};

use crate::platform::LocalClipboardEvent;

/// Maximum time a synchronous Windows `WM_RENDERFORMAT` waits for the Linux
/// peer to stream clipboard data back.
const RENDER_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum size for eager UTF-8 text prefetch (avoids `WM_RENDERFORMAT` races
/// with Windows Clipboard History and keeps pasted text alive across disconnects).
const EAGER_TEXT_MAX: usize = 1024 * 1024;
const EAGER_TEXT_TIMEOUT: Duration = Duration::from_secs(3);
/// Window during which identical text rewritten by another clipboard tool
/// (e.g. Windows Clipboard History or RustDesk) right after gliff-win wrote
/// remote text is treated as an echo rather than a new local copy.
#[cfg_attr(not(windows), allow(dead_code))]
const REMOTE_TEXT_ECHO_WINDOW: Duration = Duration::from_secs(3);

static RECENT_REMOTE_TEXT: OnceLock<Mutex<Option<(u64, Instant)>>> = OnceLock::new();

fn hash_bytes(data: &[u8]) -> u64 {
    let normalized = String::from_utf8_lossy(data).replace("\r\n", "\n");
    let mut hasher = DefaultHasher::new();
    normalized.as_bytes().hash(&mut hasher);
    hasher.finish()
}

#[cfg_attr(not(windows), allow(dead_code))]
fn remember_remote_text(bytes: &[u8], now: Instant) {
    let lock = RECENT_REMOTE_TEXT.get_or_init(|| Mutex::new(None));
    *lock.lock().unwrap_or_else(|e| e.into_inner()) = Some((hash_bytes(bytes), now));
}

#[cfg_attr(not(windows), allow(dead_code))]
fn is_recent_remote_text(bytes: &[u8], now: Instant) -> bool {
    let Some(lock) = RECENT_REMOTE_TEXT.get() else {
        return false;
    };
    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    match *guard {
        Some((h, at)) => {
            h == hash_bytes(bytes) && now.saturating_duration_since(at) <= REMOTE_TEXT_ECHO_WINDOW
        }
        None => false,
    }
}

fn pick_text_mime(mimes: &[String]) -> Option<String> {
    for preferred in ["text/plain;charset=utf-8", "UTF8_STRING", "text/plain"] {
        if let Some(found) = mimes.iter().find(|m| m.eq_ignore_ascii_case(preferred)) {
            return Some(found.clone());
        }
    }
    None
}

#[derive(Default)]
struct LocalOffer {
    serial: u32,
    mime_types: Vec<String>,
    files: LocalFiles,
}

#[derive(Default)]
struct RemoteOffer {
    serial: u32,
    text_mime: Option<String>,
    files: Vec<ClipboardFile>,
    spooled: Rc<OnceCell<Vec<PathBuf>>>,
    spool: Option<Rc<Spool>>,
}

/// Asynchronous bridge living on the session's `LocalSet` runtime.
pub struct Bridge {
    transfers: Transfers,
    jobs: Jobs,
    backend: Option<WinClipboard>,
    local: Rc<RefCell<LocalOffer>>,
    remote: Rc<RefCell<RemoteOffer>>,
    selection_gen: Rc<Cell<u64>>,
}

impl Bridge {
    pub fn new(transfers: Transfers, jobs: Jobs, backend: Option<WinClipboard>) -> Self {
        Self {
            transfers,
            jobs,
            backend,
            local: Rc::default(),
            remote: Rc::default(),
            selection_gen: Rc::new(Cell::new(0)),
        }
    }

    /// Handle a clipboard protocol message from the Gliff client.
    pub fn on_peer_msg(&self, msg: ClipboardMsg, payload: Bytes) {
        match self.transfers.on_msg(msg, payload) {
            Some(Event::Offer {
                serial,
                seen_server,
                mime_types,
                files,
            }) => self.on_remote_offer(serial, seen_server, mime_types, files),
            Some(Event::Request { id, serial, item }) => self.on_request(id, serial, item),
            None => {}
        }
    }

    /// Handle an event from the Win32 clipboard thread.
    pub fn on_local_event(&self, ev: LocalClipboardEvent) {
        match ev {
            LocalClipboardEvent::Changed { mime_types, files } => {
                self.on_local_changed(mime_types, files);
            }
            LocalClipboardEvent::RenderRequest { mime_type, reply } => {
                self.on_render_mime(mime_type, reply);
            }
            LocalClipboardEvent::RenderFilesRequest { reply } => {
                self.on_render_files(reply);
            }
        }
    }

    fn on_remote_offer(
        &self,
        serial: u32,
        seen_server: Option<u32>,
        mime_types: Vec<String>,
        files: Vec<ClipboardFile>,
    ) {
        // Crossed copies keep the host's: the client made this offer before
        // ours reached it, and drops its own selection once ours does.
        if seen_server.is_some_and(|s| s != self.local.borrow().serial)
            && !self.local.borrow().mime_types.is_empty()
        {
            return;
        }
        let advertise = local_mimes_for_offer(&mime_types, !files.is_empty());
        let text_mime = pick_text_mime(&mime_types);
        let has_binary = advertise
            .iter()
            .any(|m| m == "image/png" || m == "text/uri-list");
        let previous = std::mem::replace(
            &mut *self.remote.borrow_mut(),
            RemoteOffer {
                serial,
                text_mime: text_mime.clone(),
                files,
                ..RemoteOffer::default()
            },
        );
        if let Some(spool) = previous.spool {
            retire(spool);
        }
        let Some(backend) = self.backend.clone() else {
            return;
        };
        if advertise.is_empty() {
            // Never wipe the local Windows clipboard on an empty remote offer.
            return;
        }
        if let Some(mime) = text_mime {
            // Eagerly fetch remote UTF-8 text before touching the Windows clipboard
            // so Windows Clipboard History / other apps never hit WM_RENDERFORMAT
            // races, and failed/aborted transfers never wipe the user's clipboard.
            let transfers = self.transfers.clone();
            let remote = self.remote.clone();
            tokio::task::spawn_local(async move {
                let buf = Rc::new(RefCell::new(Vec::new()));
                let sink = VecSink::new(buf.clone(), EAGER_TEXT_MAX);
                let res = tokio::time::timeout(
                    EAGER_TEXT_TIMEOUT,
                    transfers.fetch(
                        ClipboardItem::Mime(mime),
                        serial,
                        sink,
                        Some(EAGER_TEXT_MAX as u64),
                    ),
                )
                .await;
                // Drop stale fetches if a newer offer arrived in the meantime.
                if remote.borrow().serial != serial {
                    return;
                }
                match res {
                    Ok(Ok(_)) => {
                        let data = std::mem::take(&mut *buf.borrow_mut());
                        backend.advertise(advertise, Some(data));
                    }
                    _ => {
                        // Only advertise binary formats if present; never replace the
                        // local clipboard with an empty text placeholder on fetch failure.
                        if has_binary {
                            let non_text: Vec<String> = advertise
                                .into_iter()
                                .filter(|m| m == "image/png" || m == "text/uri-list")
                                .collect();
                            backend.advertise(non_text, None);
                        }
                    }
                }
            });
        } else {
            backend.advertise(advertise, None);
        }
    }

    fn on_local_changed(&self, mime_types: Vec<String>, file_paths: Vec<PathBuf>) {
        let offered = forwardable_mimes(&mime_types);
        if offered.is_empty() && file_paths.is_empty() {
            return;
        }
        let gen = self.selection_gen.get() + 1;
        self.selection_gen.set(gen);
        {
            let mut local = self.local.borrow_mut();
            local.serial = gen as u32;
            local.mime_types = mime_types.clone();
            local.files = LocalFiles::default();
        }
        let transfers = self.transfers.clone();
        let local = self.local.clone();
        let selection_gen = self.selection_gen.clone();
        tokio::task::spawn_local(async move {
            let files = if file_paths.is_empty() {
                LocalFiles::default()
            } else {
                match tokio::task::spawn_blocking(move || list_files(&file_paths)).await {
                    Ok(Ok(f)) => f,
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e, "clipboard files not offered");
                        LocalFiles::default()
                    }
                    Err(_) => LocalFiles::default(),
                }
            };
            if selection_gen.get() != gen {
                return;
            }
            let entries = files.entries.clone();
            local.borrow_mut().files = files;
            let _ = transfers
                .send(ClipboardMsg::Offer {
                    serial: gen as u32,
                    seen_server: None,
                    mime_types: offered,
                    files: entries,
                })
                .await;
        });
    }

    fn on_request(&self, id: u32, serial: u32, item: ClipboardItem) {
        let Some(backend) = &self.backend else {
            self.transfers.refuse(id);
            return;
        };
        if serial != self.local.borrow().serial {
            tracing::debug!(id, serial, "clipboard request against a replaced offer");
            self.transfers.refuse(id);
            return;
        }
        match item {
            ClipboardItem::Mime(requested) => {
                let actual = {
                    let local = self.local.borrow();
                    resolve_mime(&requested, &local.mime_types).map(str::to_owned)
                };
                let Some(actual) = actual else {
                    self.transfers.refuse(id);
                    return;
                };
                match backend.read_mime(&actual) {
                    Ok(Some(bytes)) => {
                        self.transfers.serve(id, BytesSource::new(bytes));
                    }
                    Ok(None) => self.transfers.refuse(id),
                    Err(e) => {
                        tracing::warn!(id, error = %e, "win32 clipboard read failed");
                        self.transfers.refuse(id);
                    }
                }
            }
            ClipboardItem::File(_) => {
                let Some(path) = self.local.borrow().files.path_for(&item).map(PathBuf::from)
                else {
                    self.transfers.refuse(id);
                    return;
                };
                let transfers = self.transfers.clone();
                tokio::task::spawn_local(async move {
                    match open_source(&path).await {
                        Ok(src) => transfers.serve(id, src),
                        Err(e) => {
                            tracing::warn!(id, path = %path.display(), error = %e, "clipboard file open failed");
                            transfers.refuse(id);
                        }
                    }
                });
            }
        }
    }

    fn on_render_mime(&self, mime_type: String, reply: std_mpsc::SyncSender<Option<Vec<u8>>>) {
        let (serial, actual_mime) = {
            let r = self.remote.borrow();
            let actual = if mime_type.starts_with("text/plain") {
                r.text_mime.clone().unwrap_or(mime_type)
            } else {
                mime_type
            };
            (r.serial, actual)
        };
        if serial == 0 {
            let _ = reply.send(None);
            return;
        }
        let transfers = self.transfers.clone();
        self.jobs
            .run(describe_mime(&actual_mime), None, |meter| async move {
                let buf = Rc::new(RefCell::new(Vec::new()));
                let sink = VecSink::new(buf.clone(), MAX_ITEM as usize);
                let res = tokio::time::timeout(
                    RENDER_TIMEOUT,
                    transfers.fetch(
                        ClipboardItem::Mime(actual_mime),
                        serial,
                        meter.wrap(sink),
                        Some(MAX_ITEM),
                    ),
                )
                .await;
                match res {
                    Ok(Ok(_)) => {
                        let data = std::mem::take(&mut *buf.borrow_mut());
                        let _ = reply.send(Some(data));
                        Ok(())
                    }
                    Ok(Err(e)) => {
                        let _ = reply.send(None);
                        Err(e)
                    }
                    Err(_) => {
                        let _ = reply.send(None);
                        Err(TransferError::Timeout)
                    }
                }
            });
    }

    fn on_render_files(&self, reply: std_mpsc::SyncSender<Option<Vec<PathBuf>>>) {
        let (serial, files, spooled, spool) = {
            let mut r = self.remote.borrow_mut();
            if r.serial == 0 || r.files.is_empty() {
                let _ = reply.send(None);
                return;
            }
            if r.spool.is_none() {
                match Spool::create() {
                    Ok(s) => r.spool = Some(Rc::new(s)),
                    Err(e) => {
                        tracing::warn!(error = %e, "clipboard spool dir");
                        let _ = reply.send(None);
                        return;
                    }
                }
            }
            (
                r.serial,
                r.files.clone(),
                r.spooled.clone(),
                r.spool.clone().expect("just created"),
            )
        };
        let transfers = self.transfers.clone();
        let (label, total) = describe_files(&files);
        self.jobs.run(label, total, |meter| async move {
            match spooled
                .get_or_try_init(|| fetch_files(&transfers, &files, serial, &spool, &meter))
                .await
            {
                Ok(paths) => {
                    let _ = reply.send(Some(paths.clone()));
                    Ok(())
                }
                Err(e) => {
                    let _ = reply.send(None);
                    Err(e)
                }
            }
        });
    }
}

/// In-memory [`ChunkSource`] backed by `Bytes`.
struct BytesSource {
    data: Bytes,
}

impl BytesSource {
    fn new(data: Vec<u8>) -> Self {
        Self {
            data: Bytes::from(data),
        }
    }
}

impl ChunkSource for BytesSource {
    async fn next(&mut self) -> std::io::Result<Option<Bytes>> {
        if self.data.is_empty() {
            return Ok(None);
        }
        let n = self.data.len().min(gliff_proto::clipboard::CHUNK);
        Ok(Some(self.data.split_to(n)))
    }
}

/// In-memory [`ChunkSink`] capped at `max_bytes`.
struct VecSink {
    buf: Rc<RefCell<Vec<u8>>>,
    max_bytes: usize,
}

impl VecSink {
    fn new(buf: Rc<RefCell<Vec<u8>>>, max_bytes: usize) -> Self {
        Self { buf, max_bytes }
    }
}

impl ChunkSink for VecSink {
    async fn write(&mut self, chunk: Bytes) -> std::io::Result<()> {
        let mut buf = self.buf.borrow_mut();
        if buf.len().saturating_add(chunk.len()) > self.max_bytes {
            return Err(std::io::Error::other("clipboard item exceeds size limit"));
        }
        buf.extend_from_slice(&chunk);
        Ok(())
    }

    async fn finish(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Convert UTF-8 text to Windows UTF-16LE with CRLF line endings + NUL terminator.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn utf8_to_win16(text: &[u8]) -> Vec<u16> {
    let s = String::from_utf8_lossy(text);
    let mut out = Vec::with_capacity(s.len() + 1);
    let mut prev_cr = false;
    for ch in s.chars() {
        if ch == '\n' && !prev_cr {
            out.push('\r' as u16);
        }
        let mut enc = [0u16; 2];
        out.extend_from_slice(ch.encode_utf16(&mut enc));
        prev_cr = ch == '\r';
    }
    out.push(0);
    out
}

/// Convert Windows UTF-16LE (NUL-terminated) to UTF-8 with LF line endings.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn win16_to_utf8(wide: &[u16]) -> Vec<u8> {
    let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    let s = String::from_utf16_lossy(&wide[..end]);
    s.replace("\r\n", "\n").into_bytes()
}

// ============================================================================
// Platform-specific Win32 clipboard thread
// ============================================================================

#[cfg(windows)]
mod win_impl {
    use super::*;
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
    use std::sync::Arc;

    use anyhow::{Context, Result};
    use windows::core::w;
    use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::DataExchange::{
        AddClipboardFormatListener, CloseClipboard, EmptyClipboard, GetClipboardData,
        GetClipboardOwner, GetClipboardSequenceNumber, IsClipboardFormatAvailable, OpenClipboard,
        RegisterClipboardFormatW, RemoveClipboardFormatListener, SetClipboardData,
    };
    use windows::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE,
    };
    use windows::Win32::System::Ole::{CF_HDROP, CF_UNICODETEXT};
    use windows::Win32::System::Threading::GetCurrentProcessId;
    use windows::Win32::UI::Shell::{DragQueryFileW, DROPFILES, HDROP};
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
        GetWindowLongPtrW, GetWindowThreadProcessId, PostMessageW, PostQuitMessage, RegisterClassW,
        SetWindowLongPtrW, TranslateMessage, GWLP_USERDATA, HWND_MESSAGE, MSG, WM_APP,
        WM_CLIPBOARDUPDATE, WM_DESTROY, WM_DESTROYCLIPBOARD, WM_RENDERALLFORMATS, WM_RENDERFORMAT,
        WNDCLASSW,
    };

    const WM_GLIFF_OFFER: u32 = WM_APP + 1;
    const WM_GLIFF_READ: u32 = WM_APP + 2;
    const WM_GLIFF_QUIT: u32 = WM_APP + 3;

    /// Process-wide guards shared across all active Gliff sessions so a remote
    /// offer written by Session 1 is never echoed back as a new local copy by
    /// Session 2 or Session 3's clipboard listener window.
    static LAST_OWN_SEQ: AtomicU32 = AtomicU32::new(0);
    static IN_OWN_OFFER: AtomicUsize = AtomicUsize::new(0);

    fn is_owned_by_current_process() -> bool {
        // SAFETY: Querying clipboard owner window and its owning process ID.
        unsafe {
            let Ok(owner) = GetClipboardOwner() else {
                return false;
            };
            if owner.0.is_null() {
                return false;
            }
            let mut owner_pid = 0u32;
            let _ = GetWindowThreadProcessId(owner, Some(&mut owner_pid));
            owner_pid != 0 && owner_pid == GetCurrentProcessId()
        }
    }

    struct OfferCmd {
        mimes: Vec<String>,
        eager_text: Option<Vec<u8>>,
    }

    struct ReadCmd {
        mime: String,
        reply: std_mpsc::SyncSender<Result<Option<Vec<u8>>>>,
    }

    struct WindowState {
        tx: mpsc::UnboundedSender<LocalClipboardEvent>,
        png_fmt: u32,
        /// Registered private format (`GliffOwnSource`) written with every
        /// remote offer so all sessions recognize gliff-win's own clipboard data.
        own_fmt: u32,
        /// True while `handle_offer` is updating the Windows clipboard.
        in_offer: bool,
        /// Which mime types we currently advertise for delayed rendering.
        offered_text: bool,
        offered_png: bool,
        offered_files: bool,
    }

    struct ClipboardInner {
        hwnd: isize,
        thread: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
    }

    impl Drop for ClipboardInner {
        fn drop(&mut self) {
            // SAFETY: Asking our message-only window to close and exit its message loop.
            unsafe {
                let _ = PostMessageW(
                    Some(HWND(self.hwnd as *mut _)),
                    WM_GLIFF_QUIT,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
            if let Ok(mut guard) = self.thread.lock() {
                if let Some(t) = guard.take() {
                    let _ = t.join();
                }
            }
        }
    }

    #[derive(Clone)]
    pub struct WinClipboard {
        inner: Arc<ClipboardInner>,
    }

    impl WinClipboard {
        pub fn start(tx: mpsc::UnboundedSender<LocalClipboardEvent>) -> Result<Self> {
            let (ready_tx, ready_rx) = std_mpsc::sync_channel::<Result<isize>>(1);
            let thread = std::thread::Builder::new()
                .name("gliff-win-clipboard".into())
                .spawn(move || run_clipboard_thread(tx, ready_tx))
                .context("spawn win32 clipboard thread")?;
            let hwnd = ready_rx
                .recv()
                .context("clipboard thread exited before creating window")??;
            Ok(Self {
                inner: Arc::new(ClipboardInner {
                    hwnd,
                    thread: std::sync::Mutex::new(Some(thread)),
                }),
            })
        }

        pub fn advertise(&self, mimes: Vec<String>, eager_text: Option<Vec<u8>>) {
            let boxed = Box::into_raw(Box::new(OfferCmd { mimes, eager_text }));
            // SAFETY: Posting owned heap pointer to our message-only window which frees it.
            let ok = unsafe {
                PostMessageW(
                    Some(HWND(self.inner.hwnd as *mut _)),
                    WM_GLIFF_OFFER,
                    WPARAM(0),
                    LPARAM(boxed as isize),
                )
            };
            if ok.is_err() {
                // SAFETY: Message not queued; reclaim allocation.
                unsafe { drop(Box::from_raw(boxed)) };
            }
        }

        pub fn read_mime(&self, mime: &str) -> Result<Option<Vec<u8>>> {
            let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
            let boxed = Box::into_raw(Box::new(ReadCmd {
                mime: mime.to_owned(),
                reply: reply_tx,
            }));
            // SAFETY: Posting owned heap pointer to our message-only window which frees it.
            let ok = unsafe {
                PostMessageW(
                    Some(HWND(self.inner.hwnd as *mut _)),
                    WM_GLIFF_READ,
                    WPARAM(0),
                    LPARAM(boxed as isize),
                )
            };
            if ok.is_err() {
                // SAFETY: Message not queued; reclaim allocation.
                unsafe { drop(Box::from_raw(boxed)) };
                return Ok(None);
            }
            match reply_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(res) => res,
                Err(_) => Ok(None),
            }
        }
    }

    fn run_clipboard_thread(
        tx: mpsc::UnboundedSender<LocalClipboardEvent>,
        ready_tx: std_mpsc::SyncSender<Result<isize>>,
    ) {
        let class_name = w!("GliffWinClipboardClass");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            lpszClassName: class_name,
            ..Default::default()
        };
        // SAFETY: Registering a simple message-only window class on this thread.
        unsafe {
            let _ = RegisterClassW(&wc);
        }

        // SAFETY: RegisterClipboardFormatW is safe with a NUL-terminated wide string.
        let png_fmt = unsafe { RegisterClipboardFormatW(w!("PNG")) };
        // SAFETY: RegisterClipboardFormatW is safe with a NUL-terminated wide string.
        let own_fmt = unsafe { RegisterClipboardFormatW(w!("GliffOwnSource")) };

        let state = Box::into_raw(Box::new(WindowState {
            tx,
            png_fmt,
            own_fmt,
            in_offer: false,
            offered_text: false,
            offered_png: false,
            offered_files: false,
        }));

        // SAFETY: Creating a message-only window (HWND_MESSAGE) owned by this thread.
        let hwnd = match unsafe {
            CreateWindowExW(
                Default::default(),
                class_name,
                w!("gliff-win-clipboard"),
                Default::default(),
                0,
                0,
                0,
                0,
                Some(HWND_MESSAGE),
                None,
                None,
                None,
            )
        } {
            Ok(h) => h,
            Err(e) => {
                // SAFETY: Window creation failed; free state allocation.
                unsafe { drop(Box::from_raw(state)) };
                let _ = ready_tx.send(Err(anyhow::anyhow!("CreateWindowExW failed: {e}")));
                return;
            }
        };

        // SAFETY: Storing our WindowState pointer in GWLP_USERDATA for wnd_proc.
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, state as isize);
            let _ = AddClipboardFormatListener(hwnd);
        }
        let _ = ready_tx.send(Ok(hwnd.0 as isize));

        let mut msg = MSG::default();
        // SAFETY: Standard Win32 message loop for this thread's message-only window.
        unsafe {
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            let _ = RemoveClipboardFormatListener(hwnd);
            drop(Box::from_raw(state));
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        // SAFETY: GWLP_USERDATA holds our WindowState pointer until WM_DESTROY completes.
        let state_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WindowState };
        if state_ptr.is_null() {
            // SAFETY: Forwarding messages before GWLP_USERDATA is initialized.
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        }
        // SAFETY: Single-threaded Win32 window procedure has exclusive access to state.
        let state = unsafe { &mut *state_ptr };

        match msg {
            WM_CLIPBOARDUPDATE => {
                if state.in_offer || IN_OWN_OFFER.load(Ordering::Acquire) > 0 {
                    return LRESULT(0);
                }
                // Never echo clipboard ownership from THIS process (including
                // any other connected Gliff session's clipboard window) back to
                // Linux peers, or multiple concurrent tabs will ping-pong.
                if is_owned_by_current_process() {
                    return LRESULT(0);
                }
                // SAFETY: Checking for our own marker format and sequence number.
                let has_own_marker = state.own_fmt != 0
                    && unsafe { IsClipboardFormatAvailable(state.own_fmt) }.is_ok();
                if has_own_marker {
                    return LRESULT(0);
                }
                // SAFETY: Querying current clipboard sequence number.
                let seq = unsafe { GetClipboardSequenceNumber() };
                if seq != 0 && seq == LAST_OWN_SEQ.load(Ordering::Acquire) {
                    return LRESULT(0);
                }
                state.offered_text = false;
                state.offered_png = false;
                state.offered_files = false;
                handle_local_clipboard_update(hwnd, state);
                LRESULT(0)
            }
            WM_DESTROYCLIPBOARD => {
                state.offered_text = false;
                state.offered_png = false;
                state.offered_files = false;
                LRESULT(0)
            }
            WM_GLIFF_OFFER => {
                // SAFETY: Reclaiming Box<OfferCmd> passed via PostMessageW.
                let cmd = unsafe { Box::from_raw(lparam.0 as *mut OfferCmd) };
                handle_offer(hwnd, state, &cmd.mimes, cmd.eager_text.as_deref());
                LRESULT(0)
            }
            WM_GLIFF_READ => {
                // SAFETY: Reclaiming Box<ReadCmd> passed via PostMessageW.
                let cmd = unsafe { Box::from_raw(lparam.0 as *mut ReadCmd) };
                let res = read_clipboard_mime(hwnd, state.png_fmt, state.own_fmt, &cmd.mime);
                let _ = cmd.reply.send(res);
                LRESULT(0)
            }
            WM_RENDERFORMAT => {
                let fmt = wparam.0 as u32;
                handle_render_format(state, fmt);
                LRESULT(0)
            }
            WM_RENDERALLFORMATS => {
                // Best-effort: skip rendering all formats on shutdown to avoid blocking exit.
                LRESULT(0)
            }
            WM_GLIFF_QUIT => {
                // SAFETY: Destroying our own message-only window.
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                LRESULT(0)
            }
            WM_DESTROY => {
                // SAFETY: Ending this thread's GetMessageW loop.
                unsafe { PostQuitMessage(0) };
                LRESULT(0)
            }
            _ => {
                // SAFETY: Default window message processing.
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
        }
    }

    fn open_clipboard_retry(hwnd: HWND) -> bool {
        for attempt in 0..5 {
            // SAFETY: Standard Win32 OpenClipboard on this thread's message window.
            if unsafe { OpenClipboard(Some(hwnd)) }.is_ok() {
                return true;
            }
            if attempt < 4 {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        false
    }

    fn handle_offer(
        hwnd: HWND,
        state: &mut WindowState,
        mimes: &[String],
        eager_text: Option<&[u8]>,
    ) {
        let has_text = eager_text.is_some()
            || mimes
                .iter()
                .any(|m| m == "text/plain;charset=utf-8" || m == "text/plain");
        let has_png = mimes.iter().any(|m| m == "image/png");
        let has_files = mimes.iter().any(|m| m == "text/uri-list");

        if !has_text && !has_png && !has_files {
            return;
        }
        state.in_offer = true;
        IN_OWN_OFFER.fetch_add(1, Ordering::AcqRel);
        if !open_clipboard_retry(hwnd) {
            IN_OWN_OFFER.fetch_sub(1, Ordering::AcqRel);
            state.in_offer = false;
            return;
        }
        state.offered_text = has_text && eager_text.is_none();
        state.offered_png = has_png;
        state.offered_files = has_files;

        // SAFETY: Clipboard is open and owned by `hwnd`; set eager text or delayed formats.
        unsafe {
            let _ = EmptyClipboard();
            if let Some(bytes) = eager_text {
                remember_remote_text(bytes, Instant::now());
                let wide = utf8_to_win16(bytes);
                let raw = std::slice::from_raw_parts(wide.as_ptr().cast::<u8>(), wide.len() * 2);
                put_hglobal(CF_UNICODETEXT.0 as u32, raw);
            } else if has_text {
                let _ = SetClipboardData(CF_UNICODETEXT.0 as u32, None);
            }
            if has_png && state.png_fmt != 0 {
                let _ = SetClipboardData(state.png_fmt, None);
            }
            if has_files {
                let _ = SetClipboardData(CF_HDROP.0 as u32, None);
            }
            if state.own_fmt != 0 {
                put_hglobal(state.own_fmt, &[1]);
            }
            LAST_OWN_SEQ.store(GetClipboardSequenceNumber(), Ordering::Release);
            let _ = CloseClipboard();
            LAST_OWN_SEQ.store(GetClipboardSequenceNumber(), Ordering::Release);
        }
        IN_OWN_OFFER.fetch_sub(1, Ordering::AcqRel);
        state.in_offer = false;
    }

    fn handle_render_format(state: &mut WindowState, fmt: u32) {
        if fmt == CF_UNICODETEXT.0 as u32 && state.offered_text {
            let (tx, rx) = std_mpsc::sync_channel(1);
            let _ = state.tx.send(LocalClipboardEvent::RenderRequest {
                mime_type: "text/plain;charset=utf-8".into(),
                reply: tx,
            });
            if let Ok(Some(bytes)) = rx.recv_timeout(RENDER_TIMEOUT) {
                let wide = utf8_to_win16(&bytes);
                let raw: &[u8] =
                    // SAFETY: u16 slice reinterpreted as little-endian bytes for GlobalAlloc.
                    unsafe { std::slice::from_raw_parts(wide.as_ptr().cast::<u8>(), wide.len() * 2) };
                put_hglobal(fmt, raw);
            }
        } else if fmt == state.png_fmt && state.png_fmt != 0 && state.offered_png {
            let (tx, rx) = std_mpsc::sync_channel(1);
            let _ = state.tx.send(LocalClipboardEvent::RenderRequest {
                mime_type: "image/png".into(),
                reply: tx,
            });
            if let Ok(Some(bytes)) = rx.recv_timeout(RENDER_TIMEOUT) {
                put_hglobal(fmt, &bytes);
            }
        } else if fmt == CF_HDROP.0 as u32 && state.offered_files {
            let (tx, rx) = std_mpsc::sync_channel(1);
            let _ = state
                .tx
                .send(LocalClipboardEvent::RenderFilesRequest { reply: tx });
            if let Ok(Some(paths)) = rx.recv_timeout(RENDER_TIMEOUT) {
                let drop_bytes = build_dropfiles(&paths);
                put_hglobal(fmt, &drop_bytes);
            }
        }
    }

    fn put_hglobal(fmt: u32, data: &[u8]) {
        // SAFETY: Allocating movable HGLOBAL, copying bytes, and handing ownership
        // to the Windows clipboard (freeing `hmem` if lock or SetClipboardData fails).
        unsafe {
            let Ok(hmem) = GlobalAlloc(GMEM_MOVEABLE, data.len()) else {
                return;
            };
            let ptr = GlobalLock(hmem);
            if ptr.is_null() {
                let _ = GlobalFree(Some(hmem));
                return;
            }
            std::ptr::copy_nonoverlapping(data.as_ptr(), ptr.cast::<u8>(), data.len());
            let _ = GlobalUnlock(hmem);
            if SetClipboardData(fmt, Some(HANDLE(hmem.0))).is_err() {
                let _ = GlobalFree(Some(hmem));
            }
        }
    }

    fn build_dropfiles(paths: &[PathBuf]) -> Vec<u8> {
        let header_size = std::mem::size_of::<DROPFILES>();
        let df = DROPFILES {
            pFiles: header_size as u32,
            pt: Default::default(),
            fNC: false.into(),
            fWide: true.into(),
        };
        let mut out = Vec::with_capacity(header_size + 256);
        // SAFETY: DROPFILES is a POD Win32 struct.
        let hdr = unsafe {
            std::slice::from_raw_parts((&df as *const DROPFILES).cast::<u8>(), header_size)
        };
        out.extend_from_slice(hdr);
        for p in paths {
            for u in p.as_os_str().encode_wide() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        // Double NUL terminator.
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn handle_local_clipboard_update(hwnd: HWND, state: &mut WindowState) {
        let mut mimes: Vec<String> = Vec::new();
        let mut files = Vec::new();
        // SAFETY: Checking available clipboard formats and reading CF_HDROP paths if present.
        unsafe {
            if IsClipboardFormatAvailable(CF_UNICODETEXT.0 as u32).is_ok() {
                mimes.push("text/plain;charset=utf-8".into());
                mimes.push("text/plain".into());
            }
            if state.png_fmt != 0 && IsClipboardFormatAvailable(state.png_fmt).is_ok() {
                mimes.push("image/png".into());
            }
            if IsClipboardFormatAvailable(CF_HDROP.0 as u32).is_ok() {
                if open_clipboard_retry(hwnd) {
                    if let Ok(handle) = GetClipboardData(CF_HDROP.0 as u32) {
                        let hdrop = HDROP(handle.0);
                        let count = DragQueryFileW(hdrop, u32::MAX, None);
                        for i in 0..count {
                            let len = DragQueryFileW(hdrop, i, None);
                            if len > 0 {
                                let mut buf = vec![0u16; len as usize + 1];
                                let written = DragQueryFileW(hdrop, i, Some(&mut buf));
                                if written > 0 {
                                    let os = OsString::from_wide(&buf[..written as usize]);
                                    files.push(PathBuf::from(os));
                                }
                            }
                        }
                    }
                    let _ = CloseClipboard();
                }
                if !files.is_empty() {
                    mimes.push("text/uri-list".into());
                }
            }
        }
        // If only text is present and another tool (such as RustDesk or Windows
        // Clipboard History) just rewrote the exact same text gliff-win placed
        // on the clipboard seconds ago, suppress the echo so it cannot ping-pong.
        let text_only = files.is_empty()
            && !mimes.iter().any(|m| m == "image/png")
            && mimes.iter().any(|m| m.starts_with("text/plain"));
        if text_only {
            if let Ok(Some(bytes)) = read_clipboard_mime(
                hwnd,
                state.png_fmt,
                state.own_fmt,
                "text/plain;charset=utf-8",
            ) {
                if is_recent_remote_text(&bytes, Instant::now()) {
                    return;
                }
            }
        }
        if !mimes.is_empty() {
            let _ = state.tx.send(LocalClipboardEvent::Changed {
                mime_types: mimes,
                files,
            });
        }
    }

    fn read_clipboard_mime(
        hwnd: HWND,
        png_fmt: u32,
        own_fmt: u32,
        mime: &str,
    ) -> Result<Option<Vec<u8>>> {
        if is_owned_by_current_process() {
            return Ok(None);
        }
        // SAFETY: Checking for our own marker format before reading clipboard data.
        if own_fmt != 0 && unsafe { IsClipboardFormatAvailable(own_fmt) }.is_ok() {
            return Ok(None);
        }
        let fmt = if mime == "text/plain;charset=utf-8" || mime == "text/plain" {
            CF_UNICODETEXT.0 as u32
        } else if mime == "image/png" && png_fmt != 0 {
            png_fmt
        } else {
            return Ok(None);
        };
        if !open_clipboard_retry(hwnd) {
            return Ok(None);
        }
        // SAFETY: Clipboard is open; lock HGLOBAL handle, copy bytes, close clipboard.
        unsafe {
            let result = (|| -> Option<Vec<u8>> {
                let handle = GetClipboardData(fmt).ok()?;
                let hglobal = HGLOBAL(handle.0);
                let size = GlobalSize(hglobal);
                if size == 0 {
                    return None;
                }
                let ptr = GlobalLock(hglobal);
                if ptr.is_null() {
                    return None;
                }
                let bytes = std::slice::from_raw_parts(ptr.cast::<u8>(), size).to_vec();
                let _ = GlobalUnlock(hglobal);
                if fmt == CF_UNICODETEXT.0 as u32 {
                    let u16s: Vec<u16> = bytes
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_le_bytes(*c))
                        .collect();
                    Some(win16_to_utf8(&u16s))
                } else {
                    Some(bytes)
                }
            })();
            let _ = CloseClipboard();
            Ok(result)
        }
    }
}

#[cfg(not(windows))]
mod win_impl {
    use super::*;
    use anyhow::Result;

    #[derive(Clone)]
    pub struct WinClipboard;

    impl WinClipboard {
        pub fn start(_tx: mpsc::UnboundedSender<LocalClipboardEvent>) -> Result<Self> {
            anyhow::bail!("Win32 clipboard is only available on Windows")
        }

        pub fn advertise(&self, _mimes: Vec<String>, _eager_text: Option<Vec<u8>>) {}

        pub fn read_mime(&self, _mime: &str) -> Result<Option<Vec<u8>>> {
            Ok(None)
        }
    }
}

pub use win_impl::WinClipboard;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_win16_roundtrip_normalizes_newlines() {
        let input = b"hello\nworld\r\nline 3 \xc3\xb1";
        let w = utf8_to_win16(input);
        assert_eq!(*w.last().unwrap(), 0);
        let back = win16_to_utf8(&w);
        assert_eq!(back, b"hello\nworld\nline 3 \xc3\xb1");
    }

    #[test]
    fn recent_remote_text_suppresses_immediate_echo_and_expires() {
        let t0 = Instant::now();
        remember_remote_text(b"copied on linux", t0);
        assert!(is_recent_remote_text(
            b"copied on linux",
            t0 + Duration::from_millis(500)
        ));
        assert!(!is_recent_remote_text(
            b"different text",
            t0 + Duration::from_millis(500)
        ));
        assert!(!is_recent_remote_text(
            b"copied on linux",
            t0 + REMOTE_TEXT_ECHO_WINDOW + Duration::from_millis(1)
        ));
    }
}
