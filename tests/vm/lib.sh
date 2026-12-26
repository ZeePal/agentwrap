#!/usr/bin/env bash
# Shared configuration and VirtualBox/SSH helpers for tests/vm scripts.

VM_DIR="${VM_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
REPO_DIR="${REPO_DIR:-$(cd "${VM_DIR}/../.." && pwd)}"

VM_VERSION="${VM_VERSION:-24.04.5}"
VM_MAJOR_MINOR="${VM_MAJOR_MINOR:-$(printf '%s' "$VM_VERSION" | cut -d. -f1,2)}"
VM_NAME="${VM_NAME:-test-agentwrap-${VM_MAJOR_MINOR}}"
VM_FOLDER="${VM_FOLDER:-${HOME}/VirtualBox VMs}"
VM_OUTPUT="${VM_OUTPUT:-${VM_DIR}/output/${VM_NAME}}"
VM_DISK="${VM_DISK:-${VM_FOLDER}/${VM_NAME}/${VM_NAME}.vdi}"
VM_USER_DATA_ISO="${VM_USER_DATA_ISO:-${VM_DIR}/user_data-${VM_MAJOR_MINOR}.iso}"
VM_ISO="${VM_ISO:-${HOME}/Downloads/ubuntu-${VM_VERSION}-live-server-amd64.iso}"

VM_CPUS="${VM_CPUS:-4}"
VM_MEMORY="${VM_MEMORY:-3072}"
VM_VRAM="${VM_VRAM:-128}"
VM_ACCEL_3D="${VM_ACCEL_3D:-on}"
VM_DISK_SIZE_MB="${VM_DISK_SIZE_MB:-20480}"
VM_HEADLESS="${VM_HEADLESS:-true}"
VM_SSH_USER="${VM_SSH_USER:-zptest}"
VM_SSH_PASS="${VM_SSH_PASS:-test}"
VM_SSH_WAIT_SECS="${VM_SSH_WAIT_SECS:-60}"
VM_SNAPSHOT="${VM_SNAPSHOT:-harnesses}"

HARNESS="${HARNESS:-}"
HARNESSES="${HARNESSES:-${HARNESS:-agy codex pi claude}}"

VM_HOSTONLY_IF="${VM_HOSTONLY_IF:-vboxnet0}"
VM_HOSTONLY_IP="${VM_HOSTONLY_IP:-192.168.56.1}"
VM_HOSTONLY_DHCP_IP="${VM_HOSTONLY_DHCP_IP:-192.168.56.2}"
VM_HOSTONLY_MASK="${VM_HOSTONLY_MASK:-255.255.255.0}"
VM_HOSTONLY_DHCP_LOWER="${VM_HOSTONLY_DHCP_LOWER:-192.168.56.100}"
VM_HOSTONLY_DHCP_UPPER="${VM_HOSTONLY_DHCP_UPPER:-192.168.56.200}"

VM_SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

vm_start_vm() {
    mkdir -p "$VM_OUTPUT"
    if [[ "$VM_HEADLESS" == "true" ]]; then
        VBoxManage startvm "$VM_NAME" --type headless
    else
        VBoxManage startvm "$VM_NAME"
    fi
}

vm_is_running() {
    VBoxManage list runningvms | grep -q "\"${VM_NAME}\""
}

vm_get_ip() {
    local ip
    ip="$(VBoxManage guestproperty get "$VM_NAME" "/VirtualBox/GuestInfo/Net/0/V4/IP" | awk '/^Value: / { print $2 }')"
    if [[ -z "$ip" ]]; then
        echo "ERROR: could not read guest IP for '${VM_NAME}' (is it booted with guest additions?)" >&2
        return 1
    fi
    printf '%s\n' "$ip"
}

vm_ssh_wait() {
    if ! vm_is_running; then
        echo "ERROR: VM '${VM_NAME}' is not running (run 'make -C tests/vm start' first)" >&2
        return 1
    fi

    local deadline waited=0 ip=""
    deadline=$(( $(date +%s) + VM_SSH_WAIT_SECS ))
    while true; do
        ip="$(VBoxManage guestproperty get "$VM_NAME" "/VirtualBox/GuestInfo/Net/0/V4/IP" | awk '/^Value: / { print $2 }')"
        if [[ -n "$ip" ]] && timeout 1 bash -c ":</dev/tcp/${ip}/22" 2>/dev/null; then
            printf '%s\n' "$ip"
            return 0
        fi
        if (( $(date +%s) >= deadline )); then
            echo "ERROR: timed out waiting for SSH on '${VM_NAME}' (last IP: ${ip:-none})" >&2
            return 1
        fi
        if (( waited == 0 )); then
            echo "Waiting for '${VM_NAME}' guest IP and SSH..." >&2
            waited=1
        fi
        sleep 1
    done
}

vm_ssh() {
    local ip="$1"
    shift
    if [[ -n "$VM_SSH_PASS" ]] && command -v sshpass >/dev/null 2>&1; then
        env -u DISPLAY -u SSH_ASKPASS SSH_ASKPASS_REQUIRE=never SSHPASS="$VM_SSH_PASS" \
            sshpass -e ssh "${VM_SSH_OPTS[@]}" \
            -o PreferredAuthentications=password \
            -o PubkeyAuthentication=no \
            -o KbdInteractiveAuthentication=no \
            "${VM_SSH_USER}@${ip}" "$@"
    else
        # shellcheck disable=SC2029 # Callers supply the remote command string intentionally.
        ssh "${VM_SSH_OPTS[@]}" "${VM_SSH_USER}@${ip}" "$@"
    fi
}

vm_restore_snapshot() {
    local snap="${1:-$VM_SNAPSHOT}"
    if vm_is_running; then
        VBoxManage controlvm "$VM_NAME" poweroff || true
    fi
    VBoxManage snapshot "$VM_NAME" restore "$snap"
}

vm_find_deb() {
    local deb=""
    local matches=("${REPO_DIR}"/dist/agentwrap_*.deb)
    if [[ -f "${matches[0]}" ]]; then
        deb="${matches[0]}"
    fi
    printf '%s\n' "$deb"
}

vm_install_deb() {
    local ip="$1"
    local deb
    deb="$(vm_find_deb)"
    if [[ -z "$deb" ]]; then
        echo "ERROR: no .deb found in ${REPO_DIR}/dist/ (run 'make deb' first)" >&2
        return 1
    fi
    vm_ssh "$ip" "printf '%s\n' '${VM_SSH_PASS}' | sudo -S dpkg --force-confnew -i /mnt/agentwrap/dist/agentwrap_*.deb"
}

vm_push_creds() {
    local ip="$1"
    local -a files=()
    local h f
    for h in $HARNESSES; do
        case "$h" in
            agy)
                for f in .gemini/antigravity-cli/antigravity-oauth-token-unified .gemini/antigravity-cli/antigravity-oauth-token; do
                    if [[ -f "${HOME}/${f}" && -s "${HOME}/${f}" ]]; then files+=("$f"); fi
                done
                ;;
            codex)
                if [[ -f "${HOME}/.codex/auth.json" && -s "${HOME}/.codex/auth.json" ]]; then
                    files+=(.codex/auth.json)
                fi
                ;;
            pi)
                if [[ -f "${HOME}/.pi/agent/auth.json" && -s "${HOME}/.pi/agent/auth.json" ]]; then
                    files+=(.pi/agent/auth.json)
                fi
                ;;
            claude)
                for f in .claude/.credentials.json .claude.json; do
                    if [[ -f "${HOME}/${f}" && -s "${HOME}/${f}" ]]; then files+=("$f"); fi
                done
                ;;
            *)
                echo "ERROR: unknown harness '${h}' (expected: agy, codex, pi, claude)" >&2
                return 1
                ;;
        esac
    done

    if (( ${#files[@]} == 0 )); then
        echo "ERROR: no host credential files found for HARNESSES='${HARNESSES}'" >&2
        return 1
    fi

    echo "Pushing host creds into '${VM_NAME}': ${files[*]}"
    # shellcheck disable=SC2016 # $HOME intentionally expands inside the remote guest shell.
    tar -C "$HOME" -hcf - "${files[@]}" | vm_ssh "$ip" 'umask 077 && tar -C "$HOME" --no-same-owner --no-same-permissions -xf -'
}
