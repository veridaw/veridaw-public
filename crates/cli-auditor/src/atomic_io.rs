use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use crate::error::AuditorError;

/// Atomically writes `bytes` to `path` via a sibling `.tmp` file (`flush` + `sync_all` + `rename`).
pub fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), AuditorError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            AuditorError::Io(format!("create_dir_all({}): {err}", parent.display()))
        })?;
    }

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| AuditorError::Io(format!("invalid output path: {}", path.display())))?;
    let tmp_name = format!(".{file_name}.{}.tmp", std::process::id());
    let tmp_path = path.with_file_name(tmp_name);

    let write_res = (|| -> Result<(), AuditorError> {
        let mut tmp_file = File::create(&tmp_path)
            .map_err(|err| AuditorError::Io(format!("create({}): {err}", tmp_path.display())))?;
        tmp_file
            .write_all(bytes)
            .map_err(|err| AuditorError::Io(format!("write_all({}): {err}", tmp_path.display())))?;
        tmp_file
            .flush()
            .map_err(|err| AuditorError::Io(format!("flush({}): {err}", tmp_path.display())))?;
        tmp_file
            .sync_all()
            .map_err(|err| AuditorError::Io(format!("sync_all({}): {err}", tmp_path.display())))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(AuditorError::Io(format!(
            "rename({} -> {}): {err}",
            tmp_path.display(),
            path.display()
        )));
    }
    Ok(())
}

/// Reads an entire file from disk with contextual error reporting.
pub fn read_file_bytes(path: &Path) -> Result<Vec<u8>, AuditorError> {
    fs::read(path).map_err(|err| AuditorError::Io(format!("read({}): {err}", path.display())))
}
