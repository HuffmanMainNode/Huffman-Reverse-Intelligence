use hri_core::{elf::parse_elf_bytes, inspect_path, pe::parse_pe_bytes, read_bounded_path};
use std::path::PathBuf;

const MAX_FORMAT_PARSE_BYTES: u64 = 64 * 1024 * 1024;

fn main() {
    if let Err(code) = run() {
        eprintln!("{code}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), &'static str> {
    let mut args = std::env::args_os().skip(1);
    let command = args
        .next()
        .and_then(|value| value.into_string().ok())
        .ok_or("E_USAGE")?;
    let path = args.next().map(PathBuf::from).ok_or("E_USAGE")?;
    let max_bytes = args
        .next()
        .and_then(|value| value.into_string().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or("E_USAGE")?;
    if args.next().is_some() {
        return Err("E_USAGE");
    }

    match command.as_str() {
        "inspect" => {
            let summary = inspect_path(&path, max_bytes).map_err(|error| error.code())?;
            println!("HRI1");
            println!("{}", summary.sha256);
            println!("{}", summary.size_bytes);
            println!("{}", summary.detected_signature);
        }
        "elf-info" => {
            if max_bytes > MAX_FORMAT_PARSE_BYTES {
                return Err("E_ELF_LIMIT");
            }
            let bytes = read_bounded_path(&path, max_bytes).map_err(|error| error.code())?;
            let metadata = parse_elf_bytes(&bytes)?;
            println!("HRI-ELF1");
            println!("{}", metadata.class);
            println!("{}", metadata.endianness);
            println!("{}", metadata.machine);
            println!("{}", metadata.object_type);
            println!("{:#x}", metadata.entry_point);
            println!("{}", metadata.program_header_count);
            println!("{}", metadata.section_header_count);
            println!("{}", metadata.symbol_count);
            println!("{}", metadata.dynamic_symbol_count);
        }

        "pe-info" => {
            if max_bytes > MAX_FORMAT_PARSE_BYTES {
                return Err("E_PE_LIMIT");
            }
            let bytes = read_bounded_path(&path, max_bytes).map_err(|error| error.code())?;
            let metadata = parse_pe_bytes(&bytes)?;
            println!("HRI-PE1");
            println!("{}", metadata.class);
            println!("{}", metadata.machine);
            println!("{}", metadata.section_count);
            println!("{}", metadata.characteristics);
            println!("{:#x}", metadata.entry_point);
            println!("{:#x}", metadata.image_base);
            println!("{}", metadata.subsystem);
            println!("{}", metadata.coff_symbol_count);
        }
        _ => return Err("E_USAGE"),
    }
    Ok(())
}
