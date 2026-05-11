// ============================================================================
// Common utilities for no_std environment
// (no_std is set in main.rs crate root, inherited by all modules)
//
// This module provides:
//   - Compiler intrinsic replacements (memset, memcpy, memcmp) required by the linker
//   - C runtime stub (__CxxFrameHandler3) required by MSVC linker
//   - String utilities (strrchr, strlen, strcmp, strcpy, strcat, wcslen)
//   - Memory utilities (Memcpy)
// ============================================================================

use winapi::ctypes::{c_char, c_int, c_void, wchar_t};
use winapi::shared::basetsd::SIZE_T;
use winapi::shared::minwindef::{PBYTE, MAX_PATH};
use winapi::um::winnt::{PCHAR, PVOID, WCHAR};

// ============================================================================
// COMPILER INTRINSICS (linker requires these in no_std)
// ============================================================================

/// memset - required by core::mem::zeroed() and compiler-generated code
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memset(pTarget: *mut c_void, value: c_int, cbTarget: usize) -> *mut c_void {
    let mut p = pTarget as *mut u8;
    let mut remaining = cbTarget;
    let byte_value = value as u8;
    while remaining > 0 {
        *p = byte_value;
        p = p.add(1);
        remaining -= 1;
    }
    pTarget
}

/// memcpy - required by compiler-generated code for struct copies, etc.
///
/// [RUST-NATIVE ALTERNATIVE]: Could use core::ptr::copy_nonoverlapping internally:
///   core::ptr::copy_nonoverlapping(src as *const u8, dest as *mut u8, n);
#[unsafe(no_mangle)]
pub(crate) unsafe fn memcpy(dest: PVOID, src: PVOID, n: usize) {
    Memcpy(dest, src, n);
}

/// memcmp - required by compiler-generated code for comparisons
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcmp(s1: *const u8, s2: *const u8, n: usize) -> i32 {
    let mut i = 0;
    while i < n {
        let a = *s1.add(i);
        let b = *s2.add(i);
        if a != b {
            return a as i32 - b as i32;
        }
        i += 1;
    }
    0
}

/// MSVC C++ exception handler stub - required by MSVC linker
#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> i32 {
    0
}

// ============================================================================
// MEMORY UTILITIES
// ============================================================================

/// Byte-by-byte memory copy (used by memcpy intrinsic and available for direct use)
pub unsafe fn Memcpy(pDestination: PVOID, pSource: PVOID, sLength: SIZE_T) {
    let mut d = pDestination as PBYTE;
    let mut s = pSource as PBYTE;
    let mut len = sLength;
    while len > 0 {
        *d = *s;
        d = d.add(1);
        s = s.add(1);
        len -= 1;
    }
}

// ============================================================================
// STRING UTILITIES
// ============================================================================

/// strrchr - find last occurrence of character in string (C library replacement)
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strrchr(str: *const c_char, c: c_int) -> *mut c_char {
    let mut current = str;
    let mut last_occurrence: *mut c_char = core::ptr::null_mut();
    let target_char = c as c_char;
    while *current != 0 {
        if *current == target_char {
            last_occurrence = current as *mut c_char;
        }
        current = current.add(1);
    }
    last_occurrence
}

/// strlen - string length (C library replacement)
pub unsafe fn strlen(s: PCHAR) -> usize {
    let mut len = 0;
    while *s.add(len) != 0 {
        len += 1;
    }
    len
}

/// strcmp - string comparison (C library replacement)
pub unsafe fn strcmp(s1: *const c_char, s2: *const c_char) -> i32 {
    let mut i = 0;
    loop {
        let c1 = *s1.add(i);
        let c2 = *s2.add(i);
        if c1 != c2 || c1 == 0 {
            return (c1 as i32) - (c2 as i32);
        }
        i += 1;
    }
}

/// wcslen - wide string length
pub unsafe fn wcslen(mut s: *const wchar_t) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut len = 0;
    while len < MAX_PATH && *s != 0 {
        len += 1;
        s = s.offset(1);
    }
    len
}

/// strcpy - string copy (C library replacement)
pub unsafe fn strcpy(dest: *mut c_char, src: *const c_char) -> *mut c_char {
    let mut i = 0;
    loop {
        let c = *src.add(i);
        *dest.add(i) = c;
        if c == 0 {
            break;
        }
        i += 1;
    }
    dest
}

/// strcat - string concatenation (C library replacement)
pub unsafe fn strcat(dest: *mut c_char, src: *const c_char) -> *mut c_char {
    let mut dest_len = 0;
    while *dest.add(dest_len) != 0 {
        dest_len += 1;
    }
    strcpy(dest.add(dest_len), src);
    dest
}

// ============================================================================
// DEBUG UTILITIES
// ============================================================================

/// Creates a null-terminated file path string for debug output
pub fn null_terminated_file_macro(file_str: &str) -> &'static [u8] {
    static mut BUFFER: [u8; 256] = [0; 256];
    unsafe {
        let bytes = file_str.as_bytes();
        let len = bytes.len().min(255);
        for (i, &byte) in bytes.iter().take(len).enumerate() {
            BUFFER[i] = byte;
        }
        BUFFER[len] = 0;
        &BUFFER[..len + 1]
    }
}
