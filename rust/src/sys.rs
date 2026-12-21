//! The only unsafe code in the crate: `gethostname(2)` and `access(2)` on Unix,
//! `GetComputerNameExW` on Windows. Neither touches the network or writes anything.
#![allow(unsafe_code)]

#[cfg(unix)]
mod imp {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int};

    extern "C" {
        fn gethostname(name: *mut c_char, len: usize) -> c_int;
        fn access(path: *const c_char, mode: c_int) -> c_int;
    }

    pub fn hostname() -> Option<String> {
        let mut buf = [0u8; 256];
        // SAFETY: the buffer is valid for buf.len() bytes; gethostname writes at most that many.
        if unsafe { gethostname(buf.as_mut_ptr().cast(), buf.len()) } != 0 {
            return None;
        }
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        Some(String::from_utf8_lossy(&buf[..end]).into_owned())
    }

    pub fn can_execute(path: &str) -> bool {
        const X_OK: c_int = 1;
        let Ok(c) = CString::new(path) else { return false };
        // SAFETY: c is a valid NUL-terminated string that outlives the call.
        unsafe { access(c.as_ptr(), X_OK) == 0 }
    }
}

#[cfg(windows)]
mod imp {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetComputerNameExW(name_type: i32, buffer: *mut u16, size: *mut u32) -> i32;
    }
    const COMPUTER_NAME_PHYSICAL_DNS_HOSTNAME: i32 = 5;

    pub fn hostname() -> Option<String> {
        let mut size: u32 = 0;
        // SAFETY: a null buffer with size 0 only asks for the required size.
        unsafe { GetComputerNameExW(COMPUTER_NAME_PHYSICAL_DNS_HOSTNAME, std::ptr::null_mut(), &mut size) };
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u16; size as usize];
        // SAFETY: buf is valid for `size` u16s.
        if unsafe { GetComputerNameExW(COMPUTER_NAME_PHYSICAL_DNS_HOSTNAME, buf.as_mut_ptr(), &mut size) } == 0 {
            return None;
        }
        buf.truncate(size as usize);
        Some(String::from_utf16_lossy(&buf))
    }

    pub fn can_execute(_path: &str) -> bool {
        true // Windows has no execute bit: a regular file on PATH with a PATHEXT suffix runs
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    pub fn hostname() -> Option<String> {
        None
    }
    pub fn can_execute(_path: &str) -> bool {
        false
    }
}

pub(crate) use imp::{can_execute, hostname};
