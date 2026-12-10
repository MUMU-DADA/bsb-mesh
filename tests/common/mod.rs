use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Once;

static INIT_ENV: Once = Once::new();
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static LAST_TS_MS: AtomicU64 = AtomicU64::new(0);

/// Strictly monotonically increasing millisecond timestamp for test event helpers that assume
/// consecutive calls do not collide in the same millisecond (stays well within the 5-minute
/// future-skew window).
pub fn monotonic_now_ms() -> u64 {
    let real = bsb_mesh::protocol::now_unix_ms();
    let mut cur = LAST_TS_MS.load(Ordering::Relaxed);
    loop {
        let next = real.max(cur.saturating_add(1));
        match LAST_TS_MS.compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::Relaxed) {
            Ok(_) => return next,
            Err(actual) => cur = actual,
        }
    }
}

/// Raise soft `RLIMIT_NOFILE` once per test process so parallel SQLite + HTTP integration tests
/// do not hit macOS non-interactive shells' default 256-FD soft limit.
pub fn init_test_env() {
    INIT_ENV.call_once(|| {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        unsafe {
            #[repr(C)]
            struct Rlimit {
                rlim_cur: u64,
                rlim_max: u64,
            }
            extern "C" {
                fn getrlimit(resource: i32, rlp: *mut Rlimit) -> i32;
                fn setrlimit(resource: i32, rlp: *const Rlimit) -> i32;
            }
            #[cfg(target_os = "macos")]
            const RLIMIT_NOFILE: i32 = 8;
            #[cfg(target_os = "linux")]
            const RLIMIT_NOFILE: i32 = 7;

            let mut lim = Rlimit { rlim_cur: 0, rlim_max: 0 };
            if getrlimit(RLIMIT_NOFILE, &mut lim) == 0 {
                let target = 8192u64.min(lim.rlim_max);
                if lim.rlim_cur < target {
                    lim.rlim_cur = target;
                    let _ = setrlimit(RLIMIT_NOFILE, &lim);
                }
            }
        }
    });
}

/// Collision-proof temporary directory path that cleans itself up on drop.
/// Implements `Deref<Target = PathBuf>` so callers expecting `&PathBuf` or `&Path` work unchanged.
pub struct TempDir(pub PathBuf);

impl Deref for TempDir {
    type Target = PathBuf;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Create a globally unique temporary directory inside `std::env::temp_dir()` and return a RAII
/// `TempDir` guard that removes it when dropped.
pub fn temp_dir(tag: &str) -> TempDir {
    TempDir(unique_temp_dir(tag))
}

/// Create and return a globally unique temporary directory path (caller manages cleanup, e.g. via
/// `TempCleaner` or `Drop`).
pub fn unique_temp_dir(tag: &str) -> PathBuf {
    init_test_env();
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("bsb_mesh_t_{}_{}_{}", std::process::id(), id, tag));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub struct TempCleaner(pub PathBuf);

impl Drop for TempCleaner {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
