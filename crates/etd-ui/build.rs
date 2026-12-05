/// The UI runs on the process's main thread. Windows reserves 1 MiB for it
/// by default, macOS and Linux 8 MiB; GPUI's element tree plus a large leaf
/// render frame came close to 1 MiB in debug builds. Reserve 8 MiB on
/// Windows too (address space only; pages are committed as the stack grows).
const MAIN_STACK_RESERVE: u32 = 8 * 1024 * 1024;

fn main() {
    println!("cargo:rerun-if-changed=locales");
    println!("cargo:rerun-if-changed=app.rc");
    println!("cargo:rerun-if-changed=../../packaging/assets/icons/app.ico");

    #[cfg(target_os = "windows")]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resource::compile("app.rc", embed_resource::NONE)
            .manifest_required()
            .expect("failed to compile Windows icon resource app.rc");
    }

    // The target, not the host that runs this build script, decides the
    // linker flag. Only the etd-ui binary and the gallery example run a UI.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let flag = match std::env::var("CARGO_CFG_TARGET_ENV").as_deref() {
            Ok("msvc") => Some(format!("/STACK:{MAIN_STACK_RESERVE}")),
            Ok("gnu") => Some(format!("-Wl,--stack,{MAIN_STACK_RESERVE}")),
            _ => None,
        };
        if let Some(flag) = flag {
            println!("cargo:rustc-link-arg-bin=etd-ui={flag}");
            println!("cargo:rustc-link-arg-examples={flag}");
        }
    }
}
