// Debug console and PRINT! macro for no_std environment
// (no_std is set in main.rs crate root, inherited by all modules)

// Windows API imports for console and memory management
use winapi::{
    shared::minwindef::{MAX_PATH},
    um::{
        consoleapi::AllocConsole,      // Create a new console window
        wincon::GetConsoleWindow,      // Get handle to existing console window
        heapapi::{HeapAlloc, HeapFree, GetProcessHeap},  // Memory allocation functions
        processenv::GetStdHandle,      // Get standard input/output handles
    }
};
use winapi::um::consoleapi::WriteConsoleA;    // Write output to console
use winapi::um::winbase::STD_OUTPUT_HANDLE;   // Standard output handle constant
use winapi::um::winnt::HEAP_ZERO_MEMORY;      // Memory allocation flag for zero-initialized memory

// Additional imports for console input handling
use winapi::um::{
    consoleapi::ReadConsoleA,          // Read input from console
    handleapi::INVALID_HANDLE_VALUE,   // Invalid handle constant
    winbase::STD_INPUT_HANDLE,         // Standard input handle constant
};

// Buffer size for formatted output (twice the MAX_PATH for safety)
const ERROR_BUF_SIZE: usize = (MAX_PATH * 2) as usize;

// Global flag to track if console has been created (prevents multiple allocations)
static mut G_B_CREATED: bool = false;

//------------------------------------------------------------------------------------------------------------
// CREATE DEBUG CONSOLE FUNCTION
// Purpose: Creates a console window for debug output if one doesn't exist
// Technique: Safe console allocation with state tracking
//------------------------------------------------------------------------------------------------------------
pub unsafe extern "system" fn CreateDebugConsole() {
    // Check if console was already created to avoid multiple allocations
    if G_B_CREATED {
        return;
    }

    // Only create console if no console window exists and allocation succeeds
    if GetConsoleWindow().is_null() && AllocConsole() != 0 {
        G_B_CREATED = true;  // Set flag to prevent duplicate console creation
    }
}

//------------------------------------------------------------------------------------------------------------
// FORMATTED OUTPUT HELPER FUNCTION
// Purpose: Provides printf-like functionality for debug output in no_std environment
// Technique: Heap allocation with closure-based argument handling
//------------------------------------------------------------------------------------------------------------
pub unsafe fn with_formatted_output<F>(format: *const i8, args_func: F)
where
    F: FnOnce(*mut i8),  // Closure that handles the actual string formatting
{
    // Get the process heap for memory allocation
    let heap = GetProcessHeap();

    // Allocate zero-initialized buffer for formatted string
    let buffer = HeapAlloc(heap, HEAP_ZERO_MEMORY, ERROR_BUF_SIZE) as *mut i8;

    // Check if allocation succeeded
    if !buffer.is_null() {
        // Call the provided closure to format the string into the buffer
        // This allows variable arguments like wsprintfA to be used
        args_func(buffer);

        // Get handle to standard output for writing
        let stdout = GetStdHandle(STD_OUTPUT_HANDLE);
        let mut chars_written = 0;

        // Calculate string length by scanning for null terminator
        let mut len = 0;
        while *buffer.add(len) != 0 {
            len += 1;
        }

        // Write the formatted string to console
        WriteConsoleA(
            stdout,                     // Output handle
            buffer as _,                // String buffer
            len as _,                   // String length
            &mut chars_written,         // Bytes written (output)
            core::ptr::null_mut()       // Reserved (must be NULL)
        );

        // Free the allocated buffer to prevent memory leaks
        HeapFree(heap, 0, buffer as _);
    }
}

//------------------------------------------------------------------------------------------------------------
// STRING CONVERSION FUNCTION
// Purpose: Convert Rust string slices to C-style null-terminated strings
// Technique: Safe buffer copying with bounds checking
//------------------------------------------------------------------------------------------------------------
pub fn str_to_cstr(s: &str) -> [i8; 256] {
    let mut c_str = [0i8; 256];  // Fixed-size buffer for C string
    let bytes = s.as_bytes();     // Get raw bytes from Rust string
    let len = core::cmp::min(bytes.len(), c_str.len() - 1);  // Ensure null terminator space

    // Copy bytes to C string buffer
    for i in 0..len {
        c_str[i] = bytes[i] as i8;
    }
    c_str[len] = 0;  // Add null terminator

    c_str  // Return the C-style string
}

//------------------------------------------------------------------------------------------------------------
// PRINT MACRO (Conditionally Compiled)
// Purpose: Provides printf-like debug output macro that only compiles in debug mode
// Technique: Macro expansion with conditional compilation
//------------------------------------------------------------------------------------------------------------
//#[cfg(feature = "std_debug")]
#[macro_export]
macro_rules! PRINT {
    ($format_str:expr $(, $arg:expr)*) => {
        unsafe {
            use $crate::debug::{with_formatted_output, str_to_cstr};
            let c_format_str = str_to_cstr($format_str);
            with_formatted_output(c_format_str.as_ptr(), |buffer| {
                winapi::um::winuser::wsprintfA(buffer, c_format_str.as_ptr() $(, $arg)*);
            });
        }
    };
}

// When std_debug feature is disabled, the PRINT macro expands to nothing
// #[cfg(not(feature = "std_debug"))]
// #[macro_export]
// macro_rules! PRINT {
//     ($($arg:tt)*) => {
//         // Empty expansion - no code generated
//     };
// }

//------------------------------------------------------------------------------------------------------------
// GETCHAR FUNCTION
// Purpose: Read a single character from console input (similar to C getchar())
// Technique: Direct console input reading with proper error handling
//------------------------------------------------------------------------------------------------------------
pub fn getchar() -> Option<char> {
    unsafe {
        // Get handle to standard input
        let stdin_handle = GetStdHandle(STD_INPUT_HANDLE);

        // Check if input handle is valid
        if stdin_handle == INVALID_HANDLE_VALUE {
            return None;
        }

        // Single-character buffer for input
        let mut buffer: [u8; 1] = [0];
        let mut chars_read: u32 = 0;

        // Read one character from console
        let result = ReadConsoleA(
            stdin_handle,                   // Input handle
            buffer.as_mut_ptr() as *mut _,  // Output buffer
            1,                              // Read exactly 1 character
            &mut chars_read,                // Characters actually read
            core::ptr::null_mut()           // Reserved (must be NULL)
        );

        // Return character if read was successful
        if result != 0 && chars_read == 1 {
            Some(buffer[0] as char)
        } else {
            None  // Return None on failure
        }
    }
}