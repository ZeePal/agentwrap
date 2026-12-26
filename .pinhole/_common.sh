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

get_shared_folder_path() {
    local vm_name="$1"
    local target_name="$2"
    local info line idx name
    local -A names=()
    local -A paths=()

    if ! info="$(VBoxManage showvminfo "$vm_name" --machinereadable 2>/dev/null)"; then
        echo "ERROR: VM '${vm_name}' is not registered in VirtualBox" >&2
        exit 1
    fi

    while IFS= read -r line; do
        if [[ "$line" =~ ^SharedFolderNameMachineMapping([0-9]+)=\"(.*)\"$ ]]; then
            names["${BASH_REMATCH[1]}"]="${BASH_REMATCH[2]}"
        elif [[ "$line" =~ ^SharedFolderPathMachineMapping([0-9]+)=\"(.*)\"$ ]]; then
            paths["${BASH_REMATCH[1]}"]="${BASH_REMATCH[2]}"
        fi
    done <<< "$info"

    for idx in "${!names[@]}"; do
        name="${names[$idx]}"
        if [[ "$name" == "$target_name" ]]; then
            printf '%s\n' "${paths[$idx]:-}"
            return 0
        fi
    done
    return 1
}

normalize_existing_path() {
    local raw="$1"
    if [[ -n "$raw" && -e "$raw" ]]; then
        realpath -e "$raw"
    else
        printf '%s\n' "$raw"
    fi
}

sync_shared_folder() {
    local vm_name="$1"
    local folder_name="$2"
    local expected_path="$3"
    local mount_point="$4"
    local mode="$5"

    local cur_raw="" cur_norm=""
    if cur_raw="$(get_shared_folder_path "$vm_name" "$folder_name")"; then
        cur_norm="$(normalize_existing_path "$cur_raw")"
        if [[ "$cur_norm" == "$expected_path" ]]; then
            return 0
        fi
        VBoxManage sharedfolder remove "$vm_name" --name "$folder_name"
    fi

    local -a extra_flags=()
    if [[ "$mode" == "ro" ]]; then
        extra_flags+=(--readonly)
    fi

    VBoxManage sharedfolder add "$vm_name" \
        --name "$folder_name" \
        --hostpath "$expected_path" \
        --auto-mount-point "$mount_point" \
        --automount \
        "${extra_flags[@]}"
    echo "Rebound shared folder '${folder_name}' -> ${expected_path} (${mount_point}, ${mode})."
}

verify_shared_folders_match() {
    local vm_name="$1"
    local ws_real="$2"
    local out_real="${3:-}"
    local cur_raw cur_norm

    cur_raw="$(get_shared_folder_path "$vm_name" agentwrap || true)"
    cur_norm="$(normalize_existing_path "$cur_raw")"
    if [[ "$cur_norm" != "$ws_real" ]]; then
        echo "ERROR: VM '${vm_name}' shared folder 'agentwrap' points to '${cur_raw:-<unset>}', expected '${ws_real}'; run vm_poweroff then vm_start to rebind it." >&2
        exit 1
    fi

    if [[ -n "$out_real" ]]; then
        cur_raw="$(get_shared_folder_path "$vm_name" output || true)"
        cur_norm="$(normalize_existing_path "$cur_raw")"
        if [[ "$cur_norm" != "$out_real" ]]; then
            echo "ERROR: VM '${vm_name}' shared folder 'output' points to '${cur_raw:-<unset>}', expected '${out_real}'; run vm_poweroff then vm_start to rebind it." >&2
            exit 1
        fi
    fi
}

create_pw_file() {
    local pw_file
    pw_file="$(mktemp)"
    chmod 600 "$pw_file"
    printf '%s' "$VM_GUEST_PASS" > "$pw_file"
    printf '%s\n' "$pw_file"
}
