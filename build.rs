use std::env;

fn main() {
    println!("cargo:rerun-if-env-changed=AGENTWRAP_PREFIX");
    println!("cargo:rerun-if-env-changed=AGENTWRAP_BIN_PATH");
    println!("cargo:rerun-if-env-changed=AGENTWRAP_ROOT_HELPER_PATH");
    println!("cargo:rerun-if-env-changed=AGENTWRAP_ROOTFS_DIR");
    println!("cargo:rerun-if-env-changed=AGENTWRAP_ROOTFS_USRMERGE_DIR");
    println!("cargo:rerun-if-env-changed=AGENTWRAP_DENY_FILE");
    println!("cargo:rerun-if-env-changed=AGENTWRAP_EMPTY_FILE");
    println!("cargo:rerun-if-env-changed=AGENTWRAP_NETNS_PATH");
    println!("cargo:rerun-if-env-changed=AGENTWRAP_BWRAP_PATH");
    println!("cargo:rerun-if-env-changed=AGENTWRAP_SUDO_PATH");

    let prefix = env::var("AGENTWRAP_PREFIX").unwrap_or_else(|_| "/usr/local".to_string());
    let prefix = prefix.trim_end_matches('/');

    let bin_path = env::var("AGENTWRAP_BIN_PATH")
        .unwrap_or_else(|_| format!("{prefix}/bin/agentwrap"));
    let root_helper_path = env::var("AGENTWRAP_ROOT_HELPER_PATH")
        .unwrap_or_else(|_| format!("{prefix}/libexec/agentwrap/agentwrap-root"));
    let rootfs_dir = env::var("AGENTWRAP_ROOTFS_DIR")
        .unwrap_or_else(|_| format!("{prefix}/share/agentwrap/rootfs"));
    let rootfs_usrmerge_dir = env::var("AGENTWRAP_ROOTFS_USRMERGE_DIR")
        .unwrap_or_else(|_| format!("{prefix}/share/agentwrap/rootfs-usrmerge"));
    let deny_file = env::var("AGENTWRAP_DENY_FILE")
        .unwrap_or_else(|_| format!("{prefix}/share/agentwrap/deny-file"));
    let empty_file = env::var("AGENTWRAP_EMPTY_FILE")
        .unwrap_or_else(|_| format!("{prefix}/share/agentwrap/empty-file"));
    let netns_path = env::var("AGENTWRAP_NETNS_PATH")
        .unwrap_or_else(|_| "/run/netns/agentwrap".to_string());
    let bwrap_path = env::var("AGENTWRAP_BWRAP_PATH")
        .unwrap_or_else(|_| "/usr/bin/bwrap".to_string());
    let sudo_path = env::var("AGENTWRAP_SUDO_PATH")
        .unwrap_or_else(|_| "/usr/bin/sudo".to_string());

    println!("cargo:rustc-env=AGENTWRAP_COMPILED_BIN_PATH={bin_path}");
    println!("cargo:rustc-env=AGENTWRAP_COMPILED_ROOT_HELPER_PATH={root_helper_path}");
    println!("cargo:rustc-env=AGENTWRAP_COMPILED_ROOTFS_DIR={rootfs_dir}");
    println!("cargo:rustc-env=AGENTWRAP_COMPILED_ROOTFS_USRMERGE_DIR={rootfs_usrmerge_dir}");
    println!("cargo:rustc-env=AGENTWRAP_COMPILED_DENY_FILE={deny_file}");
    println!("cargo:rustc-env=AGENTWRAP_COMPILED_EMPTY_FILE={empty_file}");
    println!("cargo:rustc-env=AGENTWRAP_COMPILED_NETNS_PATH={netns_path}");
    println!("cargo:rustc-env=AGENTWRAP_COMPILED_BWRAP_PATH={bwrap_path}");
    println!("cargo:rustc-env=AGENTWRAP_COMPILED_SUDO_PATH={sudo_path}");
}
