//! Following the *input desktop*: when Windows shows the UAC prompt, the lock
//! screen or the sign-in screen it switches to the secure "Winlogon" desktop.
//! Only a SYSTEM process (the Rattib service's agent) may attach to it; for a
//! normal process these calls simply fail and nothing changes.

#[cfg(windows)]
mod imp {
    use std::cell::Cell;
    use windows_sys::Win32::System::StationsAndDesktops::{
        CloseDesktop, GetThreadDesktop, GetUserObjectInformationW, OpenInputDesktop, SetThreadDesktop, HDESK, UOI_NAME,
    };
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;

    thread_local! {
        /// the desktop this thread attached to (closed when it moves on)
        static MINE: Cell<HDESK> = const { Cell::new(std::ptr::null_mut()) };
    }

    fn name(h: HDESK) -> String {
        let mut buf = [0u16; 128];
        let mut n = 0u32;
        let ok = unsafe { GetUserObjectInformationW(h as _, UOI_NAME, buf.as_mut_ptr() as _, (buf.len() * 2) as u32, &mut n) };
        if ok == 0 {
            return String::new();
        }
        let len = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    /// Attach this thread to the desktop that gets the keyboard and mouse now.
    /// Returns true when it changed (capture should start over).
    pub fn follow() -> bool {
        unsafe {
            // GENERIC_ALL
            let input = OpenInputDesktop(0, 0, 0x1000_0000);
            if input.is_null() {
                return false;
            }
            let cur = GetThreadDesktop(GetCurrentThreadId());
            let (a, b) = (name(input), name(cur));
            if a.is_empty() || a.eq_ignore_ascii_case(&b) {
                CloseDesktop(input);
                return false;
            }
            if SetThreadDesktop(input) == 0 {
                CloseDesktop(input);
                return false;
            }
            let old = MINE.with(|m| m.replace(input));
            if !old.is_null() {
                CloseDesktop(old);
            }
            true
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn follow() -> bool {
        false
    }
}

pub use imp::*;
