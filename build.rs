fn main() {
    let profile = std::env::var("PROFILE").unwrap();
    if profile == "debug" {
        println!("cargo:rustc-cfg=feature=\"std_debug\"");
    }

    println!("cargo:rustc-link-arg=/ENTRY:mainCRTStartup");
    println!("cargo:rustc-link-arg=/SUBSYSTEM:CONSOLE");
}
