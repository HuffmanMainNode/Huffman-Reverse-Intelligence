use goblin::pe::{
    header::{Header, PE_MAGIC},
    optional_header::{MAGIC_32, MAGIC_64},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeMetadata {
    pub class: &'static str,
    pub machine: u16,
    pub section_count: u16,
    pub characteristics: u16,
    pub entry_point: u32,
    pub image_base: u64,
    pub subsystem: u16,
    pub coff_symbol_count: u32,
}

/// Parse PE/COFF header metadata only from a caller-bounded byte buffer.
/// No imports, exports, resources, certificates, or section contents are extracted.
pub fn parse_pe_bytes(bytes: &[u8]) -> Result<PeMetadata, &'static str> {
    if !bytes.starts_with(b"MZ") {
        return Err("E_NOT_PE");
    }
    let pe_offset_bytes = bytes.get(0x3c..0x40).ok_or("E_PE_PARSE")?;
    let pe_offset =
        u32::from_le_bytes(pe_offset_bytes.try_into().map_err(|_| "E_PE_PARSE")?) as usize;
    let signature_end = pe_offset.checked_add(4).ok_or("E_PE_PARSE")?;
    let signature = bytes.get(pe_offset..signature_end).ok_or("E_PE_PARSE")?;
    if signature != b"PE\0\0" {
        return Err("E_PE_SIGNATURE");
    }
    let header = Header::parse(bytes).map_err(|_| "E_PE_PARSE")?;
    if header.signature != PE_MAGIC {
        return Err("E_PE_SIGNATURE");
    }
    let optional = header.optional_header.ok_or("E_PE_OPTIONAL_HEADER")?;
    let class = match optional.standard_fields.magic {
        MAGIC_32 => "PE32",
        MAGIC_64 => "PE32+",
        _ => return Err("E_PE_CLASS"),
    };
    Ok(PeMetadata {
        class,
        machine: header.coff_header.machine,
        section_count: header.coff_header.number_of_sections,
        characteristics: header.coff_header.characteristics,
        entry_point: optional.standard_fields.address_of_entry_point,
        image_base: optional.windows_fields.image_base,
        subsystem: optional.windows_fields.subsystem,
        coff_symbol_count: header.coff_header.number_of_symbol_table,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_pe32() -> Vec<u8> {
        let pe_offset = 0x80;
        let optional_offset = pe_offset + 4 + 20;
        let mut bytes = vec![0_u8; optional_offset + 224 + 40];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&(pe_offset as u32).to_le_bytes());
        bytes[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
        let coff = pe_offset + 4;
        bytes[coff..coff + 2].copy_from_slice(&0x014c_u16.to_le_bytes());
        bytes[coff + 2..coff + 4].copy_from_slice(&1_u16.to_le_bytes());
        bytes[coff + 16..coff + 18].copy_from_slice(&224_u16.to_le_bytes());
        bytes[coff + 18..coff + 20].copy_from_slice(&0x0102_u16.to_le_bytes());
        bytes[optional_offset..optional_offset + 2].copy_from_slice(&MAGIC_32.to_le_bytes());
        bytes[optional_offset + 16..optional_offset + 20]
            .copy_from_slice(&0x1234_u32.to_le_bytes());
        bytes[optional_offset + 28..optional_offset + 32]
            .copy_from_slice(&0x0040_0000_u32.to_le_bytes());
        bytes[optional_offset + 68..optional_offset + 70].copy_from_slice(&3_u16.to_le_bytes());
        bytes
    }

    #[test]
    fn parses_bounded_pe32_header_metadata() {
        let metadata = parse_pe_bytes(&minimal_pe32()).expect("parse minimal PE32");
        assert_eq!(metadata.class, "PE32");
        assert_eq!(metadata.machine, 0x014c);
        assert_eq!(metadata.section_count, 1);
        assert_eq!(metadata.characteristics, 0x0102);
        assert_eq!(metadata.entry_point, 0x1234);
        assert_eq!(metadata.image_base, 0x0040_0000);
        assert_eq!(metadata.subsystem, 3);
    }

    #[test]
    fn rejects_non_pe_bytes() {
        assert_eq!(parse_pe_bytes(b"not PE"), Err("E_NOT_PE"));
    }

    #[test]
    fn parses_bounded_pe64_header_metadata() {
        let pe_offset = 0x80;
        let optional_offset = pe_offset + 4 + 20;
        let mut bytes = vec![0_u8; optional_offset + 240 + 40];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&(pe_offset as u32).to_le_bytes());
        bytes[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
        let coff = pe_offset + 4;
        bytes[coff..coff + 2].copy_from_slice(&0x8664_u16.to_le_bytes());
        bytes[coff + 2..coff + 4].copy_from_slice(&2_u16.to_le_bytes());
        bytes[coff + 16..coff + 18].copy_from_slice(&240_u16.to_le_bytes());
        bytes[optional_offset..optional_offset + 2].copy_from_slice(&MAGIC_64.to_le_bytes());
        bytes[optional_offset + 16..optional_offset + 20]
            .copy_from_slice(&0x5678_u32.to_le_bytes());
        bytes[optional_offset + 24..optional_offset + 32]
            .copy_from_slice(&0x0000_0001_4000_0000_u64.to_le_bytes());
        bytes[optional_offset + 68..optional_offset + 70].copy_from_slice(&3_u16.to_le_bytes());
        let metadata = parse_pe_bytes(&bytes).expect("parse minimal PE32+");
        assert_eq!(metadata.class, "PE32+");
        assert_eq!(metadata.machine, 0x8664);
        assert_eq!(metadata.section_count, 2);
        assert_eq!(metadata.entry_point, 0x5678);
        assert_eq!(metadata.image_base, 0x0000_0001_4000_0000);
    }

    #[test]
    fn rejects_invalid_pe_signature() {
        let mut bytes = minimal_pe32();
        bytes[0x80..0x84].copy_from_slice(b"NOPE");
        assert_eq!(parse_pe_bytes(&bytes), Err("E_PE_SIGNATURE"));
    }

    #[test]
    fn rejects_malformed_pe_offsets() {
        let mut bytes = minimal_pe32();
        bytes[0x3c..0x40].copy_from_slice(&0xffff_ffff_u32.to_le_bytes());
        assert_eq!(parse_pe_bytes(&bytes), Err("E_PE_PARSE"));
    }

    #[test]
    fn malformed_pe_prefix_corpus_never_panics() {
        for length in 0..=256 {
            let mut bytes = vec![0_u8; length];
            if length >= 2 {
                bytes[..2].copy_from_slice(b"MZ");
            }
            for (index, byte) in bytes.iter_mut().enumerate().skip(2) {
                *byte = ((index * 29 + length * 11) & 0xff) as u8;
            }
            let _ = parse_pe_bytes(&bytes);
        }
    }
}
