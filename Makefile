PREFIX ?= /usr/local
DESTDIR ?=
BINDIR := $(PREFIX)/bin
LIBEXECDIR := $(PREFIX)/libexec
DATADIR := $(PREFIX)/share
SYSCONFDIR := /etc

ifeq ($(PREFIX),/usr)
SYSTEMD_UNIT_DIR := /usr/lib/systemd/system
SYSUSERS_DIR := /usr/lib/sysusers.d
TMPFILES_DIR := /usr/lib/tmpfiles.d
else
SYSTEMD_UNIT_DIR := /etc/systemd/system
SYSUSERS_DIR :=
TMPFILES_DIR :=
endif

AGENTWRAP_ROOT_HELPER_PATH := $(LIBEXECDIR)/agentwrap/agentwrap-root
AGENTWRAP_ROOTFS_DIR := $(DATADIR)/agentwrap/rootfs
AGENTWRAP_ROOTFS_USRMERGE_DIR := $(DATADIR)/agentwrap/rootfs-usrmerge
AGENTWRAP_DENY_FILE := $(DATADIR)/agentwrap/deny-file
AGENTWRAP_EMPTY_FILE := $(DATADIR)/agentwrap/empty-file
AGENTWRAP_NETNS_PATH := /run/netns/agentwrap
AGENTWRAP_BWRAP_PATH ?= /usr/bin/bwrap
AGENTWRAP_SUDO_PATH ?= /usr/bin/sudo

ROOTFS_FHS_DIRS := usr lib lib64 bin sbin proc sys dev tmp run etc home opt var srv mnt media
ROOTFS_USRMERGE_DIRS := usr proc sys dev tmp run etc home opt var srv mnt media
ROOTFS_USRMERGE_LINKS := lib lib64 bin sbin
PY_MODULES := __init__.py ui.py conf.py check.py setup.py test_runner.py
PY_SUITES := __init__.py fs.py net.py hardening.py secrets.py runtime.py live.py

CARGO ?= cargo
CARGO_FLAGS ?= --release --locked

.PHONY: all
all: build

.PHONY: build
build:
	AGENTWRAP_PREFIX="$(PREFIX)" \
	AGENTWRAP_BIN_PATH="$(BINDIR)/agentwrap" \
	AGENTWRAP_ROOT_HELPER_PATH="$(AGENTWRAP_ROOT_HELPER_PATH)" \
	AGENTWRAP_ROOTFS_DIR="$(AGENTWRAP_ROOTFS_DIR)" \
	AGENTWRAP_ROOTFS_USRMERGE_DIR="$(AGENTWRAP_ROOTFS_USRMERGE_DIR)" \
	AGENTWRAP_DENY_FILE="$(AGENTWRAP_DENY_FILE)" \
	AGENTWRAP_EMPTY_FILE="$(AGENTWRAP_EMPTY_FILE)" \
	AGENTWRAP_NETNS_PATH="$(AGENTWRAP_NETNS_PATH)" \
	AGENTWRAP_BWRAP_PATH="$(AGENTWRAP_BWRAP_PATH)" \
	AGENTWRAP_SUDO_PATH="$(AGENTWRAP_SUDO_PATH)" \
	$(CARGO) build $(CARGO_FLAGS)

.PHONY: test
test:
	$(CARGO) test --locked
	PYTHONPATH=libexec pytest -q tests/py

.PHONY: clippy
clippy:
	$(CARGO) clippy --all-targets -- -D warnings

.PHONY: check-scripts
check-scripts:
	@set -eu; \
	tmp_root="$$(mktemp)"; \
	tmp_reset="$$(mktemp)"; \
	trap 'rm -f "$$tmp_root" "$$tmp_reset"' EXIT; \
	sed -e 's|@BINDIR@|$(BINDIR)|g' libexec/agentwrap-root.in > "$$tmp_root"; \
	sed -e 's|@LIBEXECDIR@|$(LIBEXECDIR)|g' libexec/agentwrap-netns-reset.in > "$$tmp_reset"; \
	shellcheck -s sh "$$tmp_root" examples/wrappers/aw examples/wrappers/pi examples/wrappers/codex examples/wrappers/agy examples/wrappers/claude examples/wrappers/headless-gui; \
	shellcheck -s bash libexec/agentwrap-netns-init "$$tmp_reset" packaging/build-deb.sh tests/vm/lib.sh tests/vm/build-vm tests/vm/vm-ctl tests/vm/vm_exec

.PHONY: check-python
check-python:
	python3 -m py_compile libexec/agentwrap_tools/*.py libexec/agentwrap_tools/suites/*.py tests/py/*.py
	@if command -v pylint >/dev/null 2>&1; then \
		PYTHONPATH=libexec pylint --max-line-length=120 --disable=missing-function-docstring,too-many-branches,too-many-statements,too-many-locals,too-many-arguments,too-many-positional-arguments libexec/agentwrap_tools tests/py/*.py; \
	fi

.PHONY: install
install: build
	install -d -m 0755 "$(DESTDIR)$(BINDIR)"
	install -d -m 0755 "$(DESTDIR)$(LIBEXECDIR)/agentwrap"
	install -d -m 0755 "$(DESTDIR)$(LIBEXECDIR)/agentwrap/py/agentwrap_tools/suites"
	install -d -m 0755 "$(DESTDIR)$(DATADIR)/agentwrap"
	install -d -m 0755 "$(DESTDIR)$(AGENTWRAP_ROOTFS_DIR)"
	for d in $(ROOTFS_FHS_DIRS); do \
		install -d -m 0755 "$(DESTDIR)$(AGENTWRAP_ROOTFS_DIR)/$$d"; \
	done
	install -d -m 0755 "$(DESTDIR)$(AGENTWRAP_ROOTFS_USRMERGE_DIR)"
	for d in $(ROOTFS_USRMERGE_DIRS); do \
		install -d -m 0755 "$(DESTDIR)$(AGENTWRAP_ROOTFS_USRMERGE_DIR)/$$d"; \
	done
	for l in $(ROOTFS_USRMERGE_LINKS); do \
		ln -sfn "usr/$$l" "$(DESTDIR)$(AGENTWRAP_ROOTFS_USRMERGE_DIR)/$$l"; \
	done
	: > "$(DESTDIR)$(AGENTWRAP_DENY_FILE)"
	chmod 0000 "$(DESTDIR)$(AGENTWRAP_DENY_FILE)"
	: > "$(DESTDIR)$(AGENTWRAP_EMPTY_FILE)"
	chmod 0444 "$(DESTDIR)$(AGENTWRAP_EMPTY_FILE)"

	install -m 0755 target/release/agentwrap "$(DESTDIR)$(BINDIR)/agentwrap"

	# Thin Python entrypoints in $(BINDIR) loading modular stdlib package under $(LIBEXECDIR)/agentwrap/py
	for tool in agentwrap-check agentwrap-setup agentwrap-test; do \
		sed -e 's|@LIBEXECDIR@|$(LIBEXECDIR)|g' "bin/$$tool.in" > "$(DESTDIR)$(BINDIR)/$$tool"; \
		chmod 0755 "$(DESTDIR)$(BINDIR)/$$tool"; \
	done
	for f in $(PY_MODULES); do \
		install -m 0644 "libexec/agentwrap_tools/$$f" "$(DESTDIR)$(LIBEXECDIR)/agentwrap/py/agentwrap_tools/$$f"; \
	done
	for f in $(PY_SUITES); do \
		install -m 0644 "libexec/agentwrap_tools/suites/$$f" "$(DESTDIR)$(LIBEXECDIR)/agentwrap/py/agentwrap_tools/suites/$$f"; \
	done

	sed -e 's|@BINDIR@|$(BINDIR)|g' libexec/agentwrap-root.in > "$(DESTDIR)$(AGENTWRAP_ROOT_HELPER_PATH)"
	chmod 0755 "$(DESTDIR)$(AGENTWRAP_ROOT_HELPER_PATH)"
	install -m 0755 libexec/agentwrap-netns-init "$(DESTDIR)$(LIBEXECDIR)/agentwrap/agentwrap-netns-init"
	sed -e 's|@LIBEXECDIR@|$(LIBEXECDIR)|g' libexec/agentwrap-netns-reset.in > "$(DESTDIR)$(LIBEXECDIR)/agentwrap/agentwrap-netns-reset"
	chmod 0755 "$(DESTDIR)$(LIBEXECDIR)/agentwrap/agentwrap-netns-reset"

	# Static reference templates (aw stays in templates/wrappers/, never bin/)
	install -d -m 0755 \
		"$(DESTDIR)$(DATADIR)/agentwrap/templates/apparmor" \
		"$(DESTDIR)$(DATADIR)/agentwrap/templates/nftables" \
		"$(DESTDIR)$(DATADIR)/agentwrap/templates/resolved" \
		"$(DESTDIR)$(DATADIR)/agentwrap/templates/NetworkManager" \
		"$(DESTDIR)$(DATADIR)/agentwrap/templates/netns" \
		"$(DESTDIR)$(DATADIR)/agentwrap/templates/wrappers"
	install -m 0644 templates/apparmor/bwrap "$(DESTDIR)$(DATADIR)/agentwrap/templates/apparmor/bwrap"
	install -m 0644 templates/nftables/agentwrap.nft.tmpl "$(DESTDIR)$(DATADIR)/agentwrap/templates/nftables/agentwrap.nft.tmpl"
	install -m 0644 templates/nftables/nftables.conf.example "$(DESTDIR)$(DATADIR)/agentwrap/templates/nftables/nftables.conf.example"
	install -m 0644 templates/resolved/agentwrap.conf "$(DESTDIR)$(DATADIR)/agentwrap/templates/resolved/agentwrap.conf"
	install -m 0644 templates/NetworkManager/agentwrap.conf "$(DESTDIR)$(DATADIR)/agentwrap/templates/NetworkManager/agentwrap.conf"
	install -m 0644 templates/netns/resolv.conf "$(DESTDIR)$(DATADIR)/agentwrap/templates/netns/resolv.conf"
	install -m 0755 examples/wrappers/aw "$(DESTDIR)$(DATADIR)/agentwrap/templates/wrappers/aw"
	install -m 0755 examples/wrappers/pi "$(DESTDIR)$(DATADIR)/agentwrap/templates/wrappers/pi"
	install -m 0755 examples/wrappers/codex "$(DESTDIR)$(DATADIR)/agentwrap/templates/wrappers/codex"
	install -m 0755 examples/wrappers/agy "$(DESTDIR)$(DATADIR)/agentwrap/templates/wrappers/agy"
	install -m 0755 examples/wrappers/claude "$(DESTDIR)$(DATADIR)/agentwrap/templates/wrappers/claude"
	install -m 0755 examples/wrappers/headless-gui "$(DESTDIR)$(DATADIR)/agentwrap/templates/wrappers/headless-gui"

	# System configs under /etc/agentwrap (never clobber existing admin configs on manual upgrade)
	install -d -m 0755 "$(DESTDIR)$(SYSCONFDIR)/agentwrap/profiles"
	@set -eu; \
	install_etc() { \
		src="$$1"; dst="$$2"; \
		if [ -z "$(DESTDIR)" ] && [ -e "$$dst" ]; then \
			install -m 0644 "$$src" "$$dst.new"; \
			echo "agentwrap: preserved existing $$dst (installed $$dst.new)"; \
		else \
			install -m 0644 "$$src" "$$dst"; \
		fi; \
	}; \
	install_etc "etc/agentwrap/defaults.yaml" "$(DESTDIR)$(SYSCONFDIR)/agentwrap/defaults.yaml"; \
	for f in etc/agentwrap/profiles/*.yaml; do \
		[ -f "$$f" ] || continue; \
		install_etc "$$f" "$(DESTDIR)$(SYSCONFDIR)/agentwrap/profiles/$$(basename "$$f")"; \
	done; \
	tmp_conf="$$(mktemp)"; \
	trap 'rm -f "$$tmp_conf"' EXIT; \
	sed -e 's|@PREFIX@|$(PREFIX)|g' \
	    -e 's|@BINDIR@|$(BINDIR)|g' \
	    -e 's|@LIBEXECDIR@|$(LIBEXECDIR)|g' \
	    -e 's|@DATADIR@|$(DATADIR)|g' \
	    templates/agentwrap.conf.in > "$$tmp_conf"; \
	install_etc "$$tmp_conf" "$(DESTDIR)$(SYSCONFDIR)/agentwrap/agentwrap.conf"

	# Sudoers drop-in (validated with visudo -cf when available)
	install -d -m 0750 "$(DESTDIR)$(SYSCONFDIR)/sudoers.d"
	@set -eu; \
	tmp_sudo="$$(mktemp)"; \
	trap 'rm -f "$$tmp_sudo"' EXIT; \
	sed -e 's|@LIBEXECDIR@|$(LIBEXECDIR)|g' templates/sudoers.d/agentwrap.in > "$$tmp_sudo"; \
	if command -v visudo >/dev/null 2>&1; then \
		visudo -cf "$$tmp_sudo" >/dev/null; \
	fi; \
	install -m 0440 "$$tmp_sudo" "$(DESTDIR)$(SYSCONFDIR)/sudoers.d/agentwrap"

	# Systemd unit (installed disabled), sysusers.d, & tmpfiles.d (.deb / PREFIX=/usr)
	install -d -m 0755 "$(DESTDIR)$(SYSTEMD_UNIT_DIR)"
	sed -e 's|@LIBEXECDIR@|$(LIBEXECDIR)|g' templates/systemd/agentwrap-netns.service.in > "$(DESTDIR)$(SYSTEMD_UNIT_DIR)/agentwrap-netns.service"
	chmod 0644 "$(DESTDIR)$(SYSTEMD_UNIT_DIR)/agentwrap-netns.service"
	@if [ -n "$(SYSUSERS_DIR)" ]; then \
		install -d -m 0755 "$(DESTDIR)$(SYSUSERS_DIR)"; \
		install -m 0644 templates/sysusers.d/agentwrap.conf "$(DESTDIR)$(SYSUSERS_DIR)/agentwrap.conf"; \
	fi
	@if [ -n "$(TMPFILES_DIR)" ]; then \
		install -d -m 0755 "$(DESTDIR)$(TMPFILES_DIR)"; \
		install -m 0644 templates/tmpfiles.d/agentwrap.conf "$(DESTDIR)$(TMPFILES_DIR)/agentwrap.conf"; \
	fi

.PHONY: uninstall
uninstall:
	rm -f \
		"$(DESTDIR)$(BINDIR)/agentwrap" \
		"$(DESTDIR)$(BINDIR)/agentwrap-check" \
		"$(DESTDIR)$(BINDIR)/agentwrap-test" \
		"$(DESTDIR)$(BINDIR)/agentwrap-setup" \
		"$(DESTDIR)$(SYSTEMD_UNIT_DIR)/agentwrap-netns.service"
	rm -rf "$(DESTDIR)$(LIBEXECDIR)/agentwrap" "$(DESTDIR)$(DATADIR)/agentwrap"
	@if [ -n "$(SYSUSERS_DIR)" ]; then \
		rm -f "$(DESTDIR)$(SYSUSERS_DIR)/agentwrap.conf"; \
	fi
	@if [ -n "$(TMPFILES_DIR)" ]; then \
		rm -f "$(DESTDIR)$(TMPFILES_DIR)/agentwrap.conf"; \
	fi
	@echo "agentwrap: uninstalled binaries/libexec/share/systemd unit (preserved /etc/agentwrap and /etc/sudoers.d/agentwrap)"

.PHONY: deb
deb:
	./packaging/build-deb.sh

.PHONY: clean
clean:
	$(CARGO) clean
	rm -rf dist
