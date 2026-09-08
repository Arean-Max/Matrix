use std::fs::File;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::{Error, Result};

#[cfg(windows)]
pub fn is_debugger_attached() -> bool {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CheckRemoteDebuggerPresent, IsDebuggerPresent,
    };
    unsafe {
        if IsDebuggerPresent() != 0 {
            return true;
        }
        let mut remote: i32 = 0;
        let current_proc = -1isize as windows_sys::Win32::Foundation::HANDLE;
        if CheckRemoteDebuggerPresent(current_proc, &mut remote) != 0 && remote != 0 {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
pub fn is_debugger_attached() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("TracerPid:") {
            if let Ok(pid) = rest.trim().parse::<u32>() {
                return pid != 0;
            }
        }
    }
    false
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn is_debugger_attached() -> bool {
    false
}

pub fn file_sha256(path: &Path) -> Result<[u8; 32]> {
    let mut f = File::open(path)
        .map_err(|e| Error::Package(format!("open {} for hash: {e}", path.display())))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| Error::Package(format!("read {} for hash: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

pub fn verify_file_sha256(path: &Path, expected: &[u8; 32]) -> Result<()> {
    let actual = file_sha256(path)?;
    if !bool::from(actual.ct_eq(expected)) {
        return Err(Error::Package(format!(
            "integrity check failed for {}",
            path.display()
        )));
    }
    Ok(())
}

pub fn current_exe_sha256() -> Result<[u8; 32]> {
    let exe = std::env::current_exe()
        .map_err(|e| Error::Package(format!("resolve current_exe: {e}")))?;
    file_sha256(&exe)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_hash_and_verify_work() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("eh_integrity_{}.tmp", std::process::id()));
        std::fs::write(&path, b"matrix-integrity-payload").unwrap();
        let digest = file_sha256(&path).unwrap();
        assert!(verify_file_sha256(&path, &digest).is_ok());
        let mut bad = digest;
        bad[0] ^= 0xff;
        assert!(verify_file_sha256(&path, &bad).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn current_exe_hashes() {
        let digest = current_exe_sha256().unwrap();
        assert_ne!(digest, [0u8; 32]);
    }
}
