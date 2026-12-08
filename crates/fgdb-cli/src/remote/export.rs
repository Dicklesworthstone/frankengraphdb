//! Publish a completed query export without exposing a prefix or replacing an
//! existing destination, even if another export finishes concurrently.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub(super) struct Destination {
    stage: PathBuf,
    writer: BufWriter<File>,
}

impl Destination {
    pub(super) fn new(path: &Path) -> io::Result<Self> {
        match fs::symlink_metadata(path) {
            Ok(_) => return Err(io::Error::new(ErrorKind::AlreadyExists, "export destination already exists")),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let parent = path.parent().ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "export needs a file path"))?;
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let serial = NEXT.fetch_add(1, Ordering::Relaxed);
            let stage = parent.join(format!(".fgdb-export-{}-{serial}.tmp", std::process::id()));
            if stage == path { continue; }
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&stage) {
                Ok(file) => return Ok(Self { stage, writer: BufWriter::new(file) }),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
    }

    pub(super) fn writer(&mut self) -> &mut impl Write {
        &mut self.writer
    }

    pub(super) fn publish(mut self, path: &Path) -> io::Result<()> {
        self.writer.flush()?;
        fs::hard_link(&self.stage, path)
    }
}

impl Drop for Destination {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.stage);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_and_competing_exports_never_publish_a_prefix_or_replace_an_incumbent() {
        let dir = std::env::temp_dir().join(format!(
            "fgdb-export-test-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("rows.jsonl");
        {
            let mut aborted = Destination::new(&path).unwrap();
            aborted.writer().write_all(b"prefix").unwrap();
            assert!(!path.exists());
        }
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        let mut first = Destination::new(&path).unwrap();
        let mut second = Destination::new(&path).unwrap();
        first.writer().write_all(b"complete\n").unwrap();
        second.writer().write_all(b"other\n").unwrap();
        first.publish(&path).unwrap();
        assert_eq!(second.publish(&path).unwrap_err().kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).unwrap(), b"complete\n");
        assert!(Destination::new(&path).is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
