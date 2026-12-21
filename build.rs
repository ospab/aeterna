// build.rs — AETERNA kernel build script
// Sets cfg flags based on available build artifacts:
//   doom_wad_present  — doom1.wad exists in project root → embed it
//   doom_supported    — target/doom/libdoom.a built → link DOOM engine

use std::path::Path;
use std::env;
use std::process::Command;

/// Build identity shown by `uname -a`: OSPAB_BUILD (number from build.sh, "dev"
/// otherwise), OSPAB_COMMIT (short git hash, "+" if tracked files are modified)
/// and OSPAB_BUILD_DATE (UTC).
fn build_identity(manifest: &str) {
    println!("cargo:rerun-if-env-changed=OSPAB_BUILD");
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/index");
    let build = env::var("OSPAB_BUILD").unwrap_or_else(|_| "dev".into());
    println!("cargo:rustc-env=OSPAB_BUILD={}", build);

    // OSPAB_VERSION: major.minor from Cargo.toml, the patch number grows by one with every
    // numbered ISO/image: build VERSION_BASE_BUILD + 1 is x.y.1, the next one x.y.2, ...
    // When the minor version in Cargo.toml is raised, set VERSION_BASE_BUILD to the last
    // build number of the previous minor version.
    const VERSION_BASE_BUILD: u64 = 192;
    let pkg = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".into());
    let mut parts = pkg.split('.');
    let (major, minor) = (parts.next().unwrap_or("0"), parts.next().unwrap_or("0"));
    let release_parts: Vec<_> = build.split('.').collect();
    let is_release = release_parts.len() == 3
        && release_parts.iter().all(|part| part.parse::<u64>().is_ok());
    let version = match build.parse::<u64>() {
        Ok(n) if n > VERSION_BASE_BUILD => format!("{}.{}.{}", major, minor, n - VERSION_BASE_BUILD),
        Ok(_) => format!("{}.{}.0", major, minor),
        Err(_) if is_release => build.clone(),
        Err(_) => format!("{}.{}-dev", major, minor),
    };
    println!("cargo:rustc-env=OSPAB_VERSION={}", version);

    let git = |args: &[&str]| -> Option<String> {
        let out = Command::new("git").args(args).current_dir(manifest).output().ok()?;
        if !out.status.success() { return None; }
        Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let mut commit = git(&["rev-parse", "--short", "HEAD"]).unwrap_or_else(|| "unknown".into());
    if git(&["status", "--porcelain", "--untracked-files=no"]).map_or(false, |s| !s.is_empty()) {
        commit.push('+');
    }
    println!("cargo:rustc-env=OSPAB_COMMIT={}", commit);

    // Civil date from the Unix clock (days → y-m-d, H. Hinnant's algorithm).
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + (m <= 2) as i64;
    println!("cargo:rustc-env=OSPAB_BUILD_DATE={:04}-{:02}-{:02}", y, m, d);
}

fn main() {
    let manifest = env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    build_identity(&manifest);

    // Check for doom1.wad (shareware / registered WAD)
    let wad = Path::new(&manifest).join("doom1.wad");
    if wad.exists() {
        println!("cargo:rustc-cfg=doom_wad_present");
        println!("cargo:rerun-if-changed=doom1.wad");
    }

    // Check for compiled DOOM C library
    let lib = Path::new(&manifest).join("target/doom/libdoom.a");
    if lib.exists() {
        println!("cargo:rustc-cfg=doom_supported");
        // Link only into the kernel crate (RUSTFLAGS would also hit core/alloc under build-std).
        println!("cargo:rustc-link-search=native={}", lib.parent().unwrap().display());
        println!("cargo:rustc-link-lib=static=doom");
    }
    // Relink the kernel whenever the DOOM C library is rebuilt.
    println!("cargo:rerun-if-changed=target/doom/libdoom.a");

    // First user program (built by build.sh from user/): embedded until the kernel
    // can load programs from the filesystem.
    let hello = Path::new(&manifest).join("user/target/x86_64-unknown-oos/release/hello");
    if hello.exists() {
        println!("cargo:rustc-cfg=user_hello");
        println!("cargo:rustc-env=OOS_USER_HELLO={}", hello.display());
    }
    println!("cargo:rerun-if-changed=user/target/x86_64-unknown-oos/release/hello");

    // IPC demo programs (user/ipcsrv, user/ipcclient): the boot self-test spawns both.
    let srv = Path::new(&manifest).join("user/target/x86_64-unknown-oos/release/ipcsrv");
    let cli = Path::new(&manifest).join("user/target/x86_64-unknown-oos/release/ipcclient");
    if srv.exists() && cli.exists() {
        println!("cargo:rustc-cfg=user_ipc");
        println!("cargo:rustc-env=OOS_USER_IPCSRV={}", srv.display());
        println!("cargo:rustc-env=OOS_USER_IPCCLIENT={}", cli.display());
    }
    println!("cargo:rerun-if-changed=user/target/x86_64-unknown-oos/release/ipcsrv");
    println!("cargo:rerun-if-changed=user/target/x86_64-unknown-oos/release/ipcclient");

    // Shared-memory and ring-3 driver tests (user/memtest, user/uartdrv): selftest=mem.
    let memtest = Path::new(&manifest).join("user/target/x86_64-unknown-oos/release/memtest");
    let uartdrv = Path::new(&manifest).join("user/target/x86_64-unknown-oos/release/uartdrv");
    if memtest.exists() && uartdrv.exists() {
        println!("cargo:rustc-cfg=user_mem");
        println!("cargo:rustc-env=OOS_USER_MEMTEST={}", memtest.display());
        println!("cargo:rustc-env=OOS_USER_UARTDRV={}", uartdrv.display());
    }
    println!("cargo:rerun-if-changed=user/target/x86_64-unknown-oos/release/memtest");
    println!("cargo:rerun-if-changed=user/target/x86_64-unknown-oos/release/uartdrv");

    // Device manager (user/devmgr): started at boot, also installed as /usr/bin/devctl.
    let devmgr = Path::new(&manifest).join("user/target/x86_64-unknown-oos/release/devmgr");
    if devmgr.exists() {
        println!("cargo:rustc-cfg=user_devmgr");
        println!("cargo:rustc-env=OOS_USER_DEVMGR={}", devmgr.display());
    }
    println!("cargo:rerun-if-changed=user/target/x86_64-unknown-oos/release/devmgr");
    println!("cargo::rustc-check-cfg=cfg(user_devmgr)");

    // seed, the first service process (user/seed), started at boot; proctest (user/proctest),
    // the boot self-test of the process model.
    let seed = Path::new(&manifest).join("user/target/x86_64-unknown-oos/release/seed");
    let proctest = Path::new(&manifest).join("user/target/x86_64-unknown-oos/release/proctest");
    if seed.exists() {
        println!("cargo:rustc-cfg=user_seed");
        println!("cargo:rustc-env=OOS_USER_SEED={}", seed.display());
    }
    if seed.exists() && proctest.exists() {
        println!("cargo:rustc-cfg=user_proctest");
        println!("cargo:rustc-env=OOS_USER_PROCTEST={}", proctest.display());
    }
    println!("cargo:rerun-if-changed=user/target/x86_64-unknown-oos/release/seed");
    println!("cargo:rerun-if-changed=user/target/x86_64-unknown-oos/release/proctest");
    let threadtest = Path::new(&manifest).join("user/target/x86_64-unknown-oos/release/threadtest");
    if threadtest.exists() {
        println!("cargo:rustc-cfg=user_threadtest");
        println!("cargo:rustc-env=OOS_USER_THREADTEST={}", threadtest.display());
    }
    println!("cargo:rerun-if-changed=user/target/x86_64-unknown-oos/release/threadtest");
    // The ring-3 console stack (ROADMAP item 15): console server, shell, coreutils and the
    // kernel command bridge in one program.
    let cdir = Path::new(&manifest).join("user/target/x86_64-unknown-oos/release");
    let (consoled, shbin, coreutils) = (cdir.join("consoled"), cdir.join("sh"), cdir.join("coreutils"));
    if consoled.exists() && shbin.exists() && coreutils.exists() {
        println!("cargo:rustc-cfg=user_console");
        println!("cargo:rustc-env=OOS_USER_CONSOLED={}", consoled.display());
        println!("cargo:rustc-env=OOS_USER_SH={}", shbin.display());
        println!("cargo:rustc-env=OOS_USER_COREUTILS={}", coreutils.display());
    }
    for n in ["consoled", "sh", "coreutils"] {
        println!("cargo:rerun-if-changed=user/target/x86_64-unknown-oos/release/{}", n);
    }
    println!("cargo::rustc-check-cfg=cfg(user_console)");
    println!("cargo::rustc-check-cfg=cfg(user_seed)");
    println!("cargo::rustc-check-cfg=cfg(user_proctest)");
    println!("cargo::rustc-check-cfg=cfg(user_threadtest)");

    // Declare custom cfg names so rustc doesn't warn about unexpected_cfgs
    println!("cargo::rustc-check-cfg=cfg(doom_wad_present)");
    println!("cargo::rustc-check-cfg=cfg(doom_supported)");
    println!("cargo::rustc-check-cfg=cfg(user_hello)");
    println!("cargo::rustc-check-cfg=cfg(user_ipc)");
    println!("cargo::rustc-check-cfg=cfg(user_mem)");

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=target/doom/libdoom.a");

    // Pass linker script with absolute path so rust-lld can find it regardless
    // of what directory cargo invokes the linker from.
    let linker_script = Path::new(&manifest).join("linker.ld");
    if linker_script.exists() {
        println!("cargo:rustc-link-arg=-T{}", linker_script.display());
    }
}
