# macavpn: Azure Point-to-Site VPN with Microsoft Entra ID sign-in through
# Tunnelblick on macOS. Run `make` for the list of targets.
include versions.mk

BUILD      := $(CURDIR)/build
OPENVPN    := $(BUILD)/bin/openvpn
TB_ROOT    := /Library/Application Support/Tunnelblick/Openvpn
TB_VERSION := $(OPENVPN_VERSION)-openssl-$(OPENSSL_VERSION)
TB_DIR     := $(TB_ROOT)/openvpn-$(TB_VERSION)
PYTHON     := /usr/bin/python3
CLI        := $(PYTHON) -I $(CURDIR)/macavpn.py

export OPENVPN_VERSION OPENVPN_SHA256 OPENSSL_VERSION OPENSSL_SHA256

.DEFAULT_GOAL := help
.PHONY: help build install uninstall status import token connect disconnect test clean

help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "} /^[a-z]+:.*## / {printf "  make %-11s %s\n", $$1, $$2}' $(MAKEFILE_LIST)
	@echo
	@echo "  First time:  make build install && make import PROFILE=~/Downloads/azurevpnconfig.xml"
	@echo "  Every time:  Connect in the Tunnelblick menu, or: make connect  (NAME=<connection> if several)"

build: $(OPENVPN) ## Build static OpenSSL and the patched OpenVPN into build/

$(BUILD)/openssl/lib/libcrypto.a: versions.mk scripts/build.sh
	scripts/build.sh openssl "$(BUILD)"

$(OPENVPN): $(BUILD)/openssl/lib/libcrypto.a versions.mk scripts/build.sh patches/macavpn-token-file.c
	scripts/build.sh openvpn "$(BUILD)"

install: $(OPENVPN) ## Install the patched OpenVPN into Tunnelblick (asks for sudo)
	@test -d /Applications/Tunnelblick.app || { echo "error: Tunnelblick is not installed" >&2; exit 1; }
	sudo mkdir -p "$(TB_DIR)"
	sudo install -o root -g wheel -m 0755 "$(OPENVPN)" "$(TB_DIR)/openvpn"
	sudo install -o root -g wheel -m 0744 "$(BUILD)/bin/openvpn-down-root.so" "$(TB_DIR)/openvpn-down-root.so"
	sudo install -o root -g wheel -m 0644 "$(BUILD)/bin/dns_updown_script.sh" "$(TB_DIR)/dns_updown_script.sh"
	@echo "Installed as Tunnelblick OpenVPN '$(TB_VERSION)'. Quit and restart Tunnelblick."

uninstall: ## Remove every macavpn OpenVPN build from Tunnelblick (asks for sudo)
	@found=0; \
	for d in "$(TB_ROOT)"/openvpn-*; do \
	  if [ -f "$$d/openvpn" ] && grep -qa 'macavpn' "$$d/openvpn"; then \
	    echo "removing $$d"; \
	    sudo rm -f "$$d/openvpn" "$$d/openvpn-down-root.so" "$$d/dns_updown_script.sh" && sudo rmdir "$$d" || exit 1; \
	    found=1; \
	  fi; \
	done; \
	[ $$found = 1 ] || echo "no macavpn build installed"

status: ## Show pinned, built and installed versions and newer upstream releases
	@scripts/status.sh "$(OPENVPN)" "$(TB_ROOT)"

import: ## Add an Azure VPN profile to Tunnelblick: make import PROFILE=<azurevpnconfig.xml>
	@test -n "$(PROFILE)" || { echo "usage: make import PROFILE=<azurevpnconfig.xml>" >&2; exit 1; }
	@test -x "$(TB_DIR)/openvpn" || echo "warning: patched OpenVPN not installed yet, run: make install" >&2
	$(CLI) import --openvpn-version "$(TB_VERSION)" "$(PROFILE)"

token: ## Sign in with the browser and refresh the token only
	$(CLI) token $(NAME)

connect: ## Sign in with the browser, then connect in Tunnelblick
	$(CLI) connect $(NAME)

disconnect: ## Disconnect in Tunnelblick
	$(CLI) disconnect $(NAME)

test: ## Run the unit tests
	PYTHONPATH="$(CURDIR)" $(PYTHON) -m unittest discover -s tests -v

clean: ## Delete build/ (sources, OpenSSL, OpenVPN, rendered configs)
	rm -rf "$(BUILD)"
