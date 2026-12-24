use libc::{c_char, c_int, c_uint, c_void, timeval};
use std::ffi::{CStr, CString, OsStr};
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::{ffi::OsStrExt, fs::OpenOptionsExt};
use std::path::Path;
use std::ptr::{self, NonNull};

const ERROR_SIZE: usize = 256;
const ETHERNET: c_int = 1;
const LIVE_SNAPSHOT: c_int = 65_535;

#[repr(C)]
struct Header {
    timestamp: timeval,
    captured: u32,
    original: u32,
}

#[repr(C)]
struct Filter {
    len: c_uint,
    instructions: *mut c_void,
}

// Mint installs this ABI with Wireshark/tcpdump. The verbatim soname avoids
// the unversioned linker symlink from the optional development package.
#[link(name = "libpcap.so.0.8", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn pcap_open_live(
        device: *const c_char,
        snaplen: c_int,
        promiscuous: c_int,
        timeout_ms: c_int,
        error: *mut c_char,
    ) -> *mut c_void;
    fn pcap_open_offline(path: *const c_char, error: *mut c_char) -> *mut c_void;
    fn pcap_close(handle: *mut c_void);
    fn pcap_datalink(handle: *mut c_void) -> c_int;
    fn pcap_snapshot(handle: *mut c_void) -> c_int;
    fn pcap_geterr(handle: *mut c_void) -> *const c_char;
    fn pcap_setnonblock(handle: *mut c_void, enabled: c_int, error: *mut c_char) -> c_int;
    fn pcap_compile(
        handle: *mut c_void,
        filter: *mut Filter,
        expression: *const c_char,
        optimize: c_int,
        netmask: u32,
    ) -> c_int;
    fn pcap_setfilter(handle: *mut c_void, filter: *mut Filter) -> c_int;
    fn pcap_freecode(filter: *mut Filter);
    fn pcap_next_ex(handle: *mut c_void, header: *mut *mut Header, data: *mut *const u8) -> c_int;
}

pub struct Capture(NonNull<c_void>);

pub struct Packet<'capture> {
    header: &'capture Header,
    pub bytes: &'capture [u8],
}

pub enum Read<'capture> {
    Packet(Packet<'capture>),
    Idle,
    End,
}

impl Capture {
    pub fn live(interface: &str) -> io::Result<Self> {
        let interface = CString::new(interface)?;
        let mut error = [0; ERROR_SIZE];
        // The device and error buffer remain valid for the synchronous call.
        let handle = unsafe {
            pcap_open_live(
                interface.as_ptr(),
                LIVE_SNAPSHOT,
                0,
                100,
                error.as_mut_ptr(),
            )
        };
        Self::opened(handle, &error)
    }

    pub fn offline(path: &Path) -> io::Result<Self> {
        // libpcap interprets a bare "-" as stdin. Keep file arguments literal.
        let literal = if path.as_os_str() == OsStr::new("-") {
            Path::new("./-")
        } else {
            path
        };
        let path = CString::new(literal.as_os_str().as_bytes())?;
        let mut error = [0; ERROR_SIZE];
        let handle = unsafe { pcap_open_offline(path.as_ptr(), error.as_mut_ptr()) };
        Self::opened(handle, &error)
    }

    fn opened(handle: *mut c_void, error: &[c_char; ERROR_SIZE]) -> io::Result<Self> {
        NonNull::new(handle)
            .map(Self)
            .ok_or_else(|| buffer_error(error))
    }

    pub fn ethernet_snapshot(&self) -> io::Result<u32> {
        let link = unsafe { pcap_datalink(self.0.as_ptr()) };
        if link != ETHERNET {
            return Err(io::Error::other(format!(
                "unsupported link type {link}; v0.1 requires Ethernet"
            )));
        }
        let snapshot = unsafe { pcap_snapshot(self.0.as_ptr()) };
        u32::try_from(snapshot)
            .ok()
            .filter(|&value| value != 0)
            .ok_or_else(|| io::Error::other("invalid capture snapshot length"))
    }

    pub fn nonblocking(&self) -> io::Result<()> {
        let mut error = [0; ERROR_SIZE];
        if unsafe { pcap_setnonblock(self.0.as_ptr(), 1, error.as_mut_ptr()) } == 0 {
            Ok(())
        } else {
            Err(buffer_error(&error))
        }
    }

    pub fn filter(&self, expression: &str) -> io::Result<()> {
        let expression = CString::new(expression)?;
        let mut filter = Filter {
            len: 0,
            instructions: ptr::null_mut(),
        };
        // UINT32_MAX is PCAP_NETMASK_UNKNOWN. It also avoids an interface lookup.
        if unsafe {
            pcap_compile(
                self.0.as_ptr(),
                &mut filter,
                expression.as_ptr(),
                1,
                u32::MAX,
            )
        } != 0
        {
            return Err(self.error());
        }
        let result = unsafe { pcap_setfilter(self.0.as_ptr(), &mut filter) };
        unsafe { pcap_freecode(&mut filter) };
        if result == 0 {
            Ok(())
        } else {
            Err(self.error())
        }
    }

    pub fn next(&mut self) -> io::Result<Read<'_>> {
        let mut header = ptr::null_mut();
        let mut data = ptr::null();
        match unsafe { pcap_next_ex(self.0.as_ptr(), &mut header, &mut data) } {
            1 => {
                // libpcap owns these buffers until the next read or close.
                // Borrowing &mut self prevents either operation while they are used.
                let header = unsafe { header.as_ref() }
                    .ok_or_else(|| io::Error::other("libpcap returned a missing packet header"))?;
                let bytes = if header.captured == 0 {
                    &[]
                } else if data.is_null() || u64::from(header.captured) > isize::MAX as u64 {
                    return Err(io::Error::other("invalid libpcap packet buffer"));
                } else {
                    unsafe { std::slice::from_raw_parts(data, header.captured as usize) }
                };
                Ok(Read::Packet(Packet { header, bytes }))
            }
            0 => Ok(Read::Idle),
            -2 => Ok(Read::End),
            _ => Err(self.error()),
        }
    }

    fn error(&self) -> io::Error {
        // libpcap returns a NUL-terminated error string owned by the handle.
        let error = unsafe { CStr::from_ptr(pcap_geterr(self.0.as_ptr())) };
        io::Error::other(error.to_string_lossy().into_owned())
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        unsafe { pcap_close(self.0.as_ptr()) };
    }
}

fn buffer_error(buffer: &[c_char; ERROR_SIZE]) -> io::Error {
    // The zero-initialized buffer is PCAP_ERRBUF_SIZE bytes, including the NUL.
    let error = unsafe { CStr::from_ptr(buffer.as_ptr()) };
    io::Error::other(error.to_string_lossy().into_owned())
}

pub struct Savefile(BufWriter<File>);

impl Savefile {
    pub fn new(path: &Path, snapshot: u32) -> io::Result<Self> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        let mut writer = BufWriter::new(file);
        // Classic pcap in little-endian order, microsecond timestamps, Ethernet.
        writer.write_all(&[0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0])?;
        writer.write_all(&[0; 8])?;
        writer.write_all(&snapshot.to_le_bytes())?;
        writer.write_all(&(ETHERNET as u32).to_le_bytes())?;
        Ok(Self(writer))
    }

    pub fn packet(&mut self, packet: &Packet<'_>) -> io::Result<()> {
        let seconds = u32::try_from(packet.header.timestamp.tv_sec)
            .map_err(|_| io::Error::other("packet timestamp outside classic pcap range"))?;
        let micros = u32::try_from(packet.header.timestamp.tv_usec)
            .ok()
            .filter(|&value| value < 1_000_000)
            .ok_or_else(|| io::Error::other("invalid packet timestamp"))?;
        for field in [
            seconds,
            micros,
            packet.header.captured,
            packet.header.original,
        ] {
            self.0.write_all(&field.to_le_bytes())?;
        }
        self.0.write_all(packet.bytes)
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
