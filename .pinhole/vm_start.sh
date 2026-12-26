#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=_common.sh
source "${SCRIPT_DIR}/_common.sh"

VERSION="$DEFAULT_VM_VERSION"
HEADLESS=true

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --version)
                [[ $# -ge 2 ]] || { echo "ERROR: --version requires a value" >&2; exit 1; }
                VERSION="$2"
                shift 2
                ;;
            --version=*)
                VERSION="${1#--version=}"
                shift
                ;;
            --headless|--headless=true)
                HEADLESS=true
                shift
                ;;
            --no-headless|--headless=false)
                HEADLESS=false
                shift
                ;;
            *)
                echo "ERROR: unknown argument '$1'" >&2
                exit 1
                ;;
        esac
    done
}

main() {
    parse_args "$@"
    require_vboxmanage

    local ws_real out_real vm_name state
    ws_real="$(realpath -e "${ZP_PINHOLE_WORKSPACE:?ZP_PINHOLE_WORKSPACE must be set}")"
    vm_name="$(resolve_vm_name "$VERSION")"
    state="$(get_vm_state "$vm_name")"

    # Ensure host shared-folder output path exists before verifying/rebinding
    out_real="$(resolve_output_dir "$ws_real" "$vm_name")"

    case "$state" in
        running)
            verify_shared_folders_match "$vm_name" "$ws_real" "$out_real"
            echo "VM '${vm_name}' is already running."
            exit 0
            ;;
        saved)
            verify_shared_folders_match "$vm_name" "$ws_real" "$out_real"
            ;;
        poweroff|aborted)
            sync_shared_folder "$vm_name" agentwrap "$ws_real" /mnt/agentwrap ro
            sync_shared_folder "$vm_name" output "$out_real" /mnt/output rw
            ;;
        *)
            echo "ERROR: VM '${vm_name}' cannot be started from state '${state}'" >&2
            exit 1
            ;;
    esac

    if [[ "$HEADLESS" == true ]]; then
        echo "Starting VM '${vm_name}' (headless=true)..."
        VBoxManage startvm "$vm_name" --type headless
    else
        echo "Starting VM '${vm_name}' (headless=false)..."
        VBoxManage startvm "$vm_name"
    fi
}

main "$@"
