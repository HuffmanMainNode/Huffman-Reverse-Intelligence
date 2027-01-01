use goblin::elf::Elf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfMetadata {
    pub class: &'static str,
    pub endianness: &'static str,
    pub machine: u16,
    pub object_type: u16,
    pub entry_point: u64,
    pub program_header_count: usize,
    pub section_header_count: usize,
    pub symbol_count: usize,
    pub dynamic_symbol_count: usize,
}

/// Parse bounded ELF metadata only. Callers must enforce an input-size cap
/// before passing bytes here. No code is executed and no sections are extracted.
pub fn parse_elf_bytes(bytes: &[u8]) -> Result<ElfMetadata, &'static str> {
    if !bytes.starts_with(b"\x7fELF") {
        return Err("E_NOT_ELF");
    }
    let elf = Elf::parse(bytes).map_err(|_| "E_ELF_PARSE")?;
    let class = match elf.header.e_ident[goblin::elf::header::EI_CLASS] {
        goblin::elf::header::ELFCLASS32 => "ELF32",
        goblin::elf::header::ELFCLASS64 => "ELF64",
        _ => return Err("E_ELF_CLASS"),
    };
    let endianness = match elf.header.e_ident[goblin::elf::header::EI_DATA] {
        goblin::elf::header::ELFDATA2LSB => "little",
        goblin::elf::header::ELFDATA2MSB => "big",
        _ => return Err("E_ELF_ENDIAN"),
    };
    let expected_header_size = if class == "ELF32" { 52 } else { 64 };
    if elf.header.e_ehsize != expected_header_size {
        return Err("E_ELF_HEADER_SIZE");
    }
    if elf.header.e_ident[goblin::elf::header::EI_VERSION] != goblin::elf::header::EV_CURRENT {
        return Err("E_ELF_VERSION");
    }
    Ok(ElfMetadata {
        class,
        endianness,
        machine: elf.header.e_machine,
        object_type: elf.header.e_type,
        entry_point: elf.header.e_entry,
        program_header_count: elf.program_headers.len(),
        section_header_count: elf.section_headers.len(),
        symbol_count: elf.syms.len(),
        dynamic_symbol_count: elf.dynsyms.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_elf64_le() -> Vec<u8> {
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
    fn parses_bounded_elf64_header_metadata() {
        let metadata = parse_elf_bytes(&minimal_elf64_le()).expect("parse minimal ELF");
        assert_eq!(metadata.class, "ELF64");
        assert_eq!(metadata.endianness, "little");
        assert_eq!(metadata.machine, 62);
        assert_eq!(metadata.object_type, 2);
        assert_eq!(metadata.entry_point, 0);
        assert_eq!(metadata.program_header_count, 0);
        assert_eq!(metadata.section_header_count, 0);
    }

    #[test]
    fn rejects_non_elf_bytes() {
        assert_eq!(parse_elf_bytes(b"not ELF"), Err("E_NOT_ELF"));
    }

    #[test]
    fn rejects_inconsistent_elf_header_size() {
        let mut bytes = minimal_elf64_le();
        bytes[52..54].copy_from_slice(&52_u16.to_le_bytes());
        assert_eq!(parse_elf_bytes(&bytes), Err("E_ELF_HEADER_SIZE"));
    }

    #[test]
    fn parses_elf32_big_endian_metadata() {
        let mut bytes = vec![0_u8; 52];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = goblin::elf::header::ELFCLASS32;
        bytes[5] = goblin::elf::header::ELFDATA2MSB;
        bytes[6] = goblin::elf::header::EV_CURRENT;
        bytes[16..18].copy_from_slice(&2_u16.to_be_bytes());
        bytes[18..20].copy_from_slice(&20_u16.to_be_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_be_bytes());
        bytes[40..42].copy_from_slice(&52_u16.to_be_bytes());
        let metadata = parse_elf_bytes(&bytes).expect("parse ELF32 big-endian fixture");
        assert_eq!(metadata.class, "ELF32");
        assert_eq!(metadata.endianness, "big");
        assert_eq!(metadata.machine, 20);
    }

    #[test]
    fn rejects_out_of_bounds_section_table() {
        let mut bytes = minimal_elf64_le();
        bytes[40..48].copy_from_slice(&0x1000_u64.to_le_bytes());
        bytes[60..62].copy_from_slice(&1_u16.to_le_bytes());
        assert_eq!(parse_elf_bytes(&bytes), Err("E_ELF_PARSE"));
    }

    #[test]
    fn malformed_elf_prefix_corpus_never_panics() {
        for length in 0..=256 {
            let mut bytes = vec![0_u8; length];
            if length >= 4 {
                bytes[..4].copy_from_slice(b"\x7fELF");
            }
            for (index, byte) in bytes.iter_mut().enumerate().skip(4) {
                *byte = ((index * 37 + length * 13) & 0xff) as u8;
            }
            let _ = parse_elf_bytes(&bytes);
        }
    }

    #[test]
    fn rejects_unsupported_elf_ident_encoding() {
        let mut bytes = minimal_elf64_le();
        bytes[5] = 0;
        assert!(parse_elf_bytes(&bytes).is_err());
    }
}
