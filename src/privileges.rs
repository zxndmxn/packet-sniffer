use std::io;

pub struct DropPrivileges {
    uid: libc::uid_t,
    gid: libc::gid_t,
    privileged_user: bool,
}

impl DropPrivileges {
    pub fn prepare() -> io::Result<Self> {
        let (uid, _, _) = user_ids()?;
        let (gid, _, _) = group_ids()?;
        let privileged_user = uid == 0;
        let (uid, gid) = if privileged_user {
            let message = "run with sudo from a non-root account to set the drop UID and GID";
            let uid = sudo_id("SUDO_UID").ok_or_else(|| io::Error::other(message))?;
            let gid = sudo_id("SUDO_GID").ok_or_else(|| io::Error::other(message))?;
            (uid, gid)
        } else {
            (uid, gid)
        };
        if uid == 0 || gid == 0 {
            return Err(io::Error::other("refusing a root drop UID or GID"));
        }
        Ok(Self {
            uid,
            gid,
            privileged_user,
        })
    }

    pub fn apply(self) -> io::Result<()> {
        // Every transition happens in this single-threaded process before any filter,
        // output file, or packet decoding. A failed transition cancels capture.
        sys(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) })?;
        if self.privileged_user || user_ids()?.1 == 0 || group_ids()?.1 == 0 {
            sys(unsafe { libc::setgroups(0, std::ptr::null()) })?;
        }
        sys(unsafe { libc::setresgid(self.gid, self.gid, self.gid) })?;
        sys(unsafe { libc::setresuid(self.uid, self.uid, self.uid) })?;
        if user_ids()? != (self.uid, self.uid, self.uid)
            || group_ids()? != (self.gid, self.gid, self.gid)
        {
            return Err(io::Error::other("UID or GID did not drop"));
        }

        // Linux capability ABI v3 uses two 32-bit words for each set.
        // Clearing the process sets also clears any corresponding ambient bits.
        #[repr(C)]
        struct CapabilityHeader {
            version: u32,
            pid: libc::c_int,
        }
        #[repr(C)]
        struct CapabilityData {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }
        let header = CapabilityHeader {
            version: 0x2008_0522,
            pid: 0,
        };
        let clear = [const {
            CapabilityData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            }
        }; 2];
        if unsafe { libc::syscall(libc::SYS_capset, &raw const header, clear.as_ptr()) } == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

fn sudo_id(name: &str) -> Option<u32> {
    std::env::var(name)
        .ok()?
        .parse()
        .ok()
        .filter(|&id| id != u32::MAX)
}

fn user_ids() -> io::Result<(libc::uid_t, libc::uid_t, libc::uid_t)> {
    let (mut real, mut effective, mut saved) = (0, 0, 0);
    sys(unsafe { libc::getresuid(&mut real, &mut effective, &mut saved) })?;
    Ok((real, effective, saved))
}

fn group_ids() -> io::Result<(libc::gid_t, libc::gid_t, libc::gid_t)> {
    let (mut real, mut effective, mut saved) = (0, 0, 0);
    sys(unsafe { libc::getresgid(&mut real, &mut effective, &mut saved) })?;
    Ok((real, effective, saved))
}

fn sys(status: libc::c_int) -> io::Result<()> {
    if status == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
