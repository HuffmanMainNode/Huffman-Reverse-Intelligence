pub mod elf;
pub mod pe;

use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::path::Path;

#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;

const CHUNK_SIZE: usize = 64 * 1024;
const PREFIX_SIZE: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactSummary {
    pub sha256: String,
    pub size_bytes: u64,
    pub detected_signature: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectError {
    Symlink,
    NotRegularFile,
    TooLarge,
    InputChanged,
    Io,
}

impl InspectError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Symlink => "E_SYMLINK",
            Self::NotRegularFile => "E_NOT_REGULAR",
            Self::TooLarge => "E_TOO_LARGE",
            Self::InputChanged => "E_INPUT_CHANGED",
            Self::Io => "E_IO",
        }
    }
}

impl From<io::Error> for InspectError {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

/// Read a bounded artifact through the same no-follow open and handle
/// metadata checks used by intake. The caller must supply a strict size cap.
pub fn read_bounded_path(path: &Path, max_bytes: u64) -> Result<Vec<u8>, InspectError> {
    let preflight = std::fs::symlink_metadata(path)?;
    if preflight.file_type().is_symlink() {
        return Err(InspectError::Symlink);
    }
    if !preflight.is_file() {
        return Err(InspectError::NotRegularFile);
    }
    if preflight.len() > max_bytes {
        return Err(InspectError::TooLarge);
    }

    let mut file = open_readonly_nofollow(path)?;
    let before = file.metadata()?;
    if before.file_type().is_symlink() {
        return Err(InspectError::Symlink);
    }
    if !before.is_file() {
        return Err(InspectError::NotRegularFile);
    }
    if before.len() > max_bytes {
        return Err(InspectError::TooLarge);
    }
    let before_modified = before.modified().ok();
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; CHUNK_SIZE];
    let mut total = 0_u64;
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or(InspectError::TooLarge)?;
        if total > max_bytes {
            return Err(InspectError::TooLarge);
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
    let after = file.metadata()?;
    if !after.is_file()
        || after.file_type().is_symlink()
        || after.len() != before.len()
        || after.len() != total
        || (before_modified.is_some() && after.modified().ok() != before_modified)
    {
        return Err(InspectError::InputChanged);
    }
    Ok(bytes)
}

fn open_readonly_nofollow(path: &Path) -> Result<File, InspectError> {
    let mut options = OpenOptions::new();
    options.read(true);

    #[cfg(target_os = "linux")]
    {
        // Linux O_NOFOLLOW: reject a symbolic link in the final path component.
        options.custom_flags(0x0002_0000);
    }

    #[cfg(windows)]
    {
        // FILE_FLAG_OPEN_REPARSE_POINT: open the reparse point itself for inspection.
        options.custom_flags(0x0020_0000);
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = path;
        return Err(InspectError::Io);
    }

    options.open(path).map_err(|error| {
        #[cfg(target_os = "linux")]
        if error.raw_os_error() == Some(40) {
            return InspectError::Symlink;
        }
        InspectError::from(error)
    })
}

pub fn inspect_path(path: &Path, max_bytes: u64) -> Result<ArtifactSummary, InspectError> {
    // Preflight preserves precise error codes for directories and obvious rejections.
    // Security decisions are repeated against the opened handle below.
    let preflight = std::fs::symlink_metadata(path)?;
    if preflight.file_type().is_symlink() {
        return Err(InspectError::Symlink);
    }
    if !preflight.is_file() {
        return Err(InspectError::NotRegularFile);
    }
    if preflight.len() > max_bytes {
        return Err(InspectError::TooLarge);
    }

    let mut file = open_readonly_nofollow(path)?;
    let before = file.metadata()?;
    if before.file_type().is_symlink() {
        return Err(InspectError::Symlink);
    }
    if !before.is_file() {
        return Err(InspectError::NotRegularFile);
    }
    if before.len() > max_bytes {
        return Err(InspectError::TooLarge);
    }
    let before_modified = before.modified().ok();
    let mut hasher = Sha256::new();
    let mut total = 0_u64;
    let mut prefix = Vec::with_capacity(PREFIX_SIZE);
    let mut buffer = [0_u8; CHUNK_SIZE];

    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or(InspectError::TooLarge)?;
        if total > max_bytes {
            return Err(InspectError::TooLarge);
        }
        if prefix.len() < PREFIX_SIZE {
            let take = (PREFIX_SIZE - prefix.len()).min(count);
            prefix.extend_from_slice(&buffer[..take]);
        }
        hasher.update(&buffer[..count]);
    }

    let after = file.metadata()?;
    if !after.is_file()
        || after.file_type().is_symlink()
        || after.len() != before.len()
        || after.len() != total
        || (before_modified.is_some() && after.modified().ok() != before_modified)
    {
        return Err(InspectError::InputChanged);
    }

    let digest = hasher.finalize();
    let sha256 = digest.iter().map(|byte| format!("{byte:02x}")).collect();

    Ok(ArtifactSummary {
        sha256,
        size_bytes: total,
        detected_signature: identify_signature(&prefix),
    })
}

fn identify_signature(prefix: &[u8]) -> &'static str {
    if prefix.starts_with(b"\x7fELF") {
        // Parse only the bounded ELF header. Never pass the full artifact to
        // Goblin in this intake stage; later parser stages need their own
        // explicit size, offset, and resource limits.
        let Ok(header) = goblin::elf::Elf::parse_header(prefix) else {
            return "elf_invalid";
        };
        let class = header.e_ident[goblin::elf::header::EI_CLASS];
        let data = header.e_ident[goblin::elf::header::EI_DATA];
        let expected_size = match class {
            goblin::elf::header::ELFCLASS32 => 52,
            goblin::elf::header::ELFCLASS64 => 64,
            _ => return "elf_invalid",
        };
        if header.e_ehsize != expected_size
            || header.e_ident[goblin::elf::header::EI_VERSION] != goblin::elf::header::EV_CURRENT
            || !matches!(
                data,
                goblin::elf::header::ELFDATA2LSB | goblin::elf::header::ELFDATA2MSB
            )
        {
            return "elf_invalid";
        }
        match (class, data) {
            (goblin::elf::header::ELFCLASS32, goblin::elf::header::ELFDATA2LSB) => "elf32_le",
            (goblin::elf::header::ELFCLASS32, goblin::elf::header::ELFDATA2MSB) => "elf32_be",
            (goblin::elf::header::ELFCLASS64, goblin::elf::header::ELFDATA2LSB) => "elf64_le",
            (goblin::elf::header::ELFCLASS64, goblin::elf::header::ELFDATA2MSB) => "elf64_be",
            _ => "elf_invalid",
        }
    } else if prefix.starts_with(b"MZ") {
        "pe_or_dos_mz"
    } else if prefix.starts_with(b"%PDF-") {
        "pdf"
    } else if prefix.starts_with(b"PK\x03\x04")
        || prefix.starts_with(b"PK\x05\x06")
        || prefix.starts_with(b"PK\x07\x08")
    {
        "zip"
    } else if prefix.starts_with(b"\x1f\x8b") {
        "gzip"
    } else if prefix.starts_with(b"\xfe\xed\xfa\xce")
        || prefix.starts_with(b"\xce\xfa\xed\xfe")
        || prefix.starts_with(b"\xfe\xed\xfa\xcf")
        || prefix.starts_with(b"\xcf\xfa\xed\xfe")
        || prefix.starts_with(b"\xca\xfe\xba\xbe")
        || prefix.starts_with(b"\xbe\xba\xfe\xca")
    {
        "macho_or_fat"
    } else {
        "unknown"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    fn fixture(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "hri-{name}-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&path, bytes).expect("write fixture");
        path
    }

    #[test]
    fn hashes_empty_file() {
        let path = fixture("empty", b"");
        let result = inspect_path(&path, 0).expect("inspect empty file");
        assert_eq!(
            result.sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(result.size_bytes, 0);
        assert_eq!(result.detected_signature, "unknown");
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn matches_sha256_known_vector_for_abc() {
        let path = fixture("sha256-abc", b"abc");
        let result = inspect_path(&path, 3).expect("inspect abc fixture");
        assert_eq!(
            result.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(result.size_bytes, 3);
        fs::remove_file(path).unwrap();
    }

    fn elf64_le_fixture() -> Vec<u8> {
        let mut bytes = vec![0_u8; 64];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = goblin::elf::header::ELFCLASS64;
        bytes[5] = goblin::elf::header::ELFDATA2LSB;
        bytes[6] = goblin::elf::header::EV_CURRENT;
        bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        bytes
    }

    #[test]
    fn hashes_content_and_identifies_valid_elf64_header() {
        let mut bytes = elf64_le_fixture();
        bytes.extend_from_slice(b"sample");
        let path = fixture("elf", &bytes);
        let result = inspect_path(&path, 128).expect("inspect fixture");
        assert_eq!(result.detected_signature, "elf64_le");
        assert_eq!(result.size_bytes, 70);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn identifies_valid_elf32_big_endian_header() {
        let mut bytes = vec![0_u8; 64];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = goblin::elf::header::ELFCLASS32;
        bytes[5] = goblin::elf::header::ELFDATA2MSB;
        bytes[6] = goblin::elf::header::EV_CURRENT;
        bytes[16..18].copy_from_slice(&2_u16.to_be_bytes());
        bytes[18..20].copy_from_slice(&20_u16.to_be_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_be_bytes());
        bytes[40..42].copy_from_slice(&52_u16.to_be_bytes());
        assert_eq!(identify_signature(&bytes), "elf32_be");
    }

    #[test]
    fn rejects_truncated_or_invalid_elf_header() {
        assert_eq!(identify_signature(b"\x7fELF"), "elf_invalid");
        let mut bytes = elf64_le_fixture();
        bytes[52..54].copy_from_slice(&52_u16.to_le_bytes());
        assert_eq!(identify_signature(&bytes), "elf_invalid");
    }

    #[test]
    fn rejects_invalid_elf_class_endianness_and_version() {
        let mut bytes = elf64_le_fixture();
        bytes[4] = 0;
        assert_eq!(identify_signature(&bytes), "elf_invalid");

        let mut bytes = elf64_le_fixture();
        bytes[5] = 0;
        assert_eq!(identify_signature(&bytes), "elf_invalid");

        let mut bytes = elf64_le_fixture();
        bytes[6] = 0;
        assert_eq!(identify_signature(&bytes), "elf_invalid");
    }

    #[test]
    fn identifies_valid_elf32_little_endian_header() {
        let mut bytes = vec![0_u8; 52];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = goblin::elf::header::ELFCLASS32;
        bytes[5] = goblin::elf::header::ELFDATA2LSB;
        bytes[6] = goblin::elf::header::EV_CURRENT;
        bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&3_u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[40..42].copy_from_slice(&52_u16.to_le_bytes());
        assert_eq!(identify_signature(&bytes), "elf32_le");
    }

    #[test]
    fn rejects_input_above_limit() {
        let path = fixture("large", b"12345");
        assert_eq!(inspect_path(&path, 4), Err(InspectError::TooLarge));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn bounded_reader_returns_contents_and_enforces_limit() {
        let path = fixture("bounded-read", b"abcdef");
        assert_eq!(read_bounded_path(&path, 6).unwrap(), b"abcdef");
        assert_eq!(read_bounded_path(&path, 5), Err(InspectError::TooLarge));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_directory() {
        let path = std::env::temp_dir().join(format!(
            "hri-dir-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        assert_eq!(inspect_path(&path, 10), Err(InspectError::NotRegularFile));
        fs::remove_dir(path).unwrap();
    }

    #[test]
    fn identifies_supported_signature_prefixes() {
        let fixtures: &[(&[u8], &str)] = &[
            (b"\x7fELF", "elf_invalid"),
            (b"MZ", "pe_or_dos_mz"),
            (b"%PDF-", "pdf"),
            (b"PK\x03\x04", "zip"),
            (b"\x1f\x8b", "gzip"),
            (b"\xfe\xed\xfa\xce", "macho_or_fat"),
            (b"not-a-known-format", "unknown"),
        ];
        for (prefix, expected) in fixtures {
            assert_eq!(identify_signature(prefix), *expected);
        }
    }

    #[test]
    fn rejects_nonempty_file_when_limit_is_zero() {
        let path = fixture("zero-limit", b"x");
        assert_eq!(inspect_path(&path, 0), Err(InspectError::TooLarge));
        fs::remove_file(path).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn rejects_windows_file_reparse_point() {
        use std::os::windows::fs::symlink_file;
        let target = fixture("windows-target", b"data");
        let link = target.with_extension("windows-link");
        symlink_file(&target, &link).expect("create Windows file symlink");
        assert_eq!(inspect_path(&link, 10), Err(InspectError::Symlink));
        assert_eq!(read_bounded_path(&link, 10), Err(InspectError::Symlink));
        fs::remove_file(link).unwrap();
        fs::remove_file(target).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink() {
        use std::os::unix::fs::symlink;
        let target = fixture("target", b"data");
        let link = target.with_extension("link");
        symlink(&target, &link).unwrap();
        assert_eq!(inspect_path(&link, 10), Err(InspectError::Symlink));
        assert_eq!(read_bounded_path(&link, 10), Err(InspectError::Symlink));
        fs::remove_file(link).unwrap();
        fs::remove_file(target).unwrap();
    }
}
