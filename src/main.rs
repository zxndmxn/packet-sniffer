mod decode;
mod pcap;
mod privileges;

use clap::Parser;
use pcap::{Capture, Read, Savefile};
use privileges::DropPrivileges;
use std::error::Error;
use std::io::{self, Write};
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static STOP: AtomicBool = AtomicBool::new(false);

#[derive(Parser)]
#[command(
    version,
    about = "Summarize Ethernet packets from one Linux interface or a capture file"
)]
struct Arguments {
    /// Capture from one interface, such as lo or enp3s0
    #[arg(short, long, required_unless_present = "read", conflicts_with = "read")]
    interface: Option<String>,

    /// Read a pcap or pcapng file
    #[arg(short, long)]
    read: Option<PathBuf>,

    /// Apply a libpcap BPF expression, such as 'udp port 53'
    #[arg(short, long, allow_hyphen_values = true)]
    filter: Option<String>,

    /// Write matching packets to a new classic pcap file
    #[arg(short, long)]
    write: Option<PathBuf>,

    /// Stop after this many matching packets
    #[arg(short, long)]
    count: Option<NonZeroU64>,
}

fn main() -> ExitCode {
    match run(Arguments::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("packet-sniffer: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Arguments) -> Result<(), Box<dyn Error>> {
    let privileges = DropPrivileges::prepare()?;
    let mut capture = if let Some(interface) = args.interface {
        if interface == "any" || interface.trim().is_empty() {
            return Err("choose one named interface".into());
        }
        let capture = Capture::live(&interface)
            .map_err(|err| format!("open capture on {interface}: {err}"))?;
        privileges
            .apply()
            .map_err(|err| format!("drop privileges: {err}"))?;
        capture.nonblocking()?;
        capture
    } else {
        privileges
            .apply()
            .map_err(|err| format!("drop privileges: {err}"))?;
        let path = args.read.ok_or("choose an interface or a capture file")?;
        Capture::offline(&path).map_err(|err| format!("open {}: {err}", path.display()))?
    };
    let snapshot = capture.ethernet_snapshot()?;
    if let Some(filter) = args.filter {
        capture
            .filter(&filter)
            .map_err(|err| format!("BPF filter: {err}"))?;
    }
    install_signal_handlers()?;
    let mut save = args
        .write
        .map(|path| {
            Savefile::new(&path, snapshot)
                .map_err(|err| format!("create {}: {err}", path.display()))
        })
        .transpose()?;
    let mut output = io::stdout().lock();
    let result = summarize(
        &mut capture,
        &mut save,
        &mut output,
        args.count.map(NonZeroU64::get),
    );
    // Flush a valid partial capture even if a later packet or stdout write failed.
    let saved = save.as_mut().map(Savefile::flush).transpose();
    result?;
    saved?;
    output.flush()?;
    Ok(())
}

fn summarize(
    capture: &mut Capture,
    save: &mut Option<Savefile>,
    output: &mut impl Write,
    mut remaining: Option<u64>,
) -> io::Result<()> {
    while !STOP.load(Ordering::Relaxed) {
        match capture.next()? {
            Read::Idle => std::thread::sleep(Duration::from_millis(20)),
            Read::End => break,
            Read::Packet(packet) => {
                if let Some(save) = save {
                    save.packet(&packet)?;
                }
                writeln!(output, "{}", decode::summarize(packet.bytes))?;
                if let Some(remaining) = &mut remaining {
                    *remaining -= 1;
                    if *remaining == 0 {
                        break;
                    }
                }
            }
        }
    }
    Ok(())
}

extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

fn install_signal_handlers() -> io::Result<()> {
    // Zero initializes unused fields of the Linux sigaction; libc initializes the mask.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = stop as *const () as libc::sighandler_t;
    action.sa_flags = libc::SA_RESTART;
    if unsafe { libc::sigemptyset(&mut action.sa_mask) } == -1 {
        return Err(io::Error::last_os_error());
    }
    for signal in [libc::SIGINT, libc::SIGTERM] {
        if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } == -1 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
