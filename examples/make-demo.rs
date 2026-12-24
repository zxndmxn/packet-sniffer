mod support;

use std::fs::OpenOptions;
use std::io;
use std::path::PathBuf;

fn main() -> io::Result<()> {
    let output = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target/demo.pcap"));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&output)?;
    support::write_pcap(file, &support::demo_frames())?;
    println!("{}", output.display());
    Ok(())
}
