#!/usr/bin/env bash
# Shared helpers for .pinhole VirtualBox scripts.

readonly VM_NAME_PREFIX="${VM_NAME_PREFIX:-test-agentwrap}"
# shellcheck disable=SC2034 # Used by .pinhole scripts that source _common.sh.
readonly DEFAULT_VM_VERSION="${VM_VERSION:-24.04}"
# shellcheck disable=SC2034 # Used by .pinhole scripts that source _common.sh.
readonly DEFAULT_VM_GUEST_USER="zptest"
readonly VM_GUEST_PASS="test"

require_vboxmanage() {
    if ! command -v VBoxManage >/dev/null 2>&1; then
        echo "ERROR: VBoxManage not found in PATH" >&2
        exit 1
    fi
}

resolve_vm_name() {
    local version="${1:-$DEFAULT_VM_VERSION}"
    if [[ ! "$version" =~ ^[0-9]{2}\.[0-9]{2}$ ]]; then
        echo "ERROR: invalid VM version '${version}' (expected NN.NN, e.g. 24.04)" >&2
        exit 1
    fi
    printf '%s-%s\n' "$VM_NAME_PREFIX" "$version"
}

resolve_guest_user() {
    local user="${1:-$DEFAULT_VM_GUEST_USER}"
    case "$user" in
        zptest|zptest2)
            printf '%s\n' "$user"
            ;;
        *)
            echo "ERROR: invalid guest user '${user}' (allowed: zptest, zptest2)" >&2
            exit 1
            ;;
    esac
}

get_vm_state() {
    local vm_name="$1"
    local info line
    if ! info="$(VBoxManage showvminfo "$vm_name" --machinereadable 2>/dev/null)"; then
        echo "ERROR: VM '${vm_name}' is not registered in VirtualBox" >&2
        exit 1
    fi
    while IFS= read -r line; do
        if [[ "$line" == VMState=\"*\" ]]; then
            line="${line#VMState=\"}"
            printf '%s\n' "${line%\"}"
            return 0
        fi
    done <<< "$info"
    echo "ERROR: could not determine VMState for '${vm_name}'" >&2
    exit 1
}

resolve_output_dir() {
    local ws_real="$1"
    local vm_name="$2"
    local path
    for path in \
        "${ws_real}/tests" \
        "${ws_real}/tests/vm" \
        "${ws_real}/tests/vm/output" \
        "${ws_real}/tests/vm/output/${vm_name}"
    do
        if [[ -L "$path" ]]; then
            echo "ERROR: refusing to traverse symlink '${path}'" >&2
            exit 1
        fi
    done

    local out_dir="${ws_real}/tests/vm/output/${vm_name}"
    mkdir -p "$out_dir"

    local out_real
    out_real="$(realpath -e "$out_dir")"
    if [[ "$out_real" != "${ws_real}/tests/vm/output/${vm_name}" ]]; then
        echo "ERROR: output directory '${out_real}' escapes workspace" >&2
        exit 1
    fi
    printf '%s\n' "$out_real"
}

create_pw_file() {
    local pw_file
    pw_file="$(mktemp)"
    chmod 600 "$pw_file"
    printf '%s' "$VM_GUEST_PASS" > "$pw_file"
    printf '%s\n' "$pw_file"
}
