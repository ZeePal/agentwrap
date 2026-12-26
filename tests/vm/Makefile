.DEFAULT_GOAL := help

VM_CTL := $(CURDIR)/vm-ctl
BUILD_VM := $(CURDIR)/build-vm

# Optional overrides exported to helper scripts (defaults live in lib.sh)
export VM_VERSION VM_NAME VM_FOLDER VM_OUTPUT VM_DISK VM_USER_DATA_ISO VM_ISO
export VM_CPUS VM_MEMORY VM_VRAM VM_ACCEL_3D VM_DISK_SIZE_MB VM_HEADLESS
export VM_SSH_USER VM_SSH_PASS VM_SSH_WAIT_SECS VM_SNAPSHOT
export VM_HOSTONLY_IF VM_HOSTONLY_IP VM_HOSTONLY_DHCP_IP VM_HOSTONLY_MASK
export VM_HOSTONLY_DHCP_LOWER VM_HOSTONLY_DHCP_UPPER
export HARNESS HARNESSES

.PHONY: help setup-net build start stop status ip ssh reset restore destroy \
	install-deb install-examples test push-creds live-test

help:
	@echo "VM lifecycle:"
	@echo "  setup-net          Configure VirtualBox host-only interface & DHCP"
	@echo "  build              Create & provision test VM and take clean-base snapshot"
	@echo "  start              Start VM (VM_HEADLESS=false for GUI)"
	@echo "  stop               Power off VM"
	@echo "  status             Show VM state and active snapshot"
	@echo "  ip                 Print guest IPv4 address"
	@echo "  ssh                Wait for SSH and open shell in VM"
	@echo "  reset              Power off, restore clean-base snapshot, and start VM"
	@echo "  restore            Power off and restore VM_SNAPSHOT (default: harnesses)"
	@echo "  destroy            Power off and permanently delete VM, disk, and seed ISO"
	@echo ""
	@echo "VM testing:"
	@echo "  install-deb        Install latest dist/agentwrap_*.deb into VM"
	@echo "  install-examples   Copy /mnt/agentwrap/examples/ into VM ~/.config/agentwrap"
	@echo "  test               Install .deb (if built) and run agentwrap-check + agentwrap-test"
	@echo "  push-creds         Stream host harness creds over SSH into VM"
	@echo "  live-test          Boot, install .deb, push creds, run live suite, restore snapshot"

setup-net:
	@$(BUILD_VM) setup-net

build:
	@$(BUILD_VM) build

start:
	@$(VM_CTL) start

stop:
	@$(VM_CTL) stop

status:
	@$(VM_CTL) status

ip:
	@$(VM_CTL) ip

ssh:
	@$(VM_CTL) ssh

reset:
	@$(VM_CTL) reset

restore:
	@$(VM_CTL) restore

destroy:
	@$(VM_CTL) destroy

install-deb:
	@$(VM_CTL) install-deb

install-examples:
	@$(VM_CTL) install-examples

test:
	@$(VM_CTL) test

push-creds:
	@$(VM_CTL) push-creds

live-test:
	@$(VM_CTL) live-test
