# macavpn: Azure Point-to-Site VPN with Microsoft Entra ID sign-in through
# Tunnelblick on macOS. Run `make` for the list of targets. Everything except
# build, test and clean is the `macavpn` command (also installed by Homebrew).
include versions.mk

BUILD      := $(CURDIR)/build
OPENVPN    := $(BUILD)/bin/openvpn
PYTHON     := /usr/bin/python3
MACAVPN    := $(CURDIR)/macavpn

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
	$(MACAVPN) install

uninstall: ## Remove every macavpn OpenVPN build from Tunnelblick (asks for sudo)
	$(MACAVPN) uninstall

status: ## Show versions, newer upstream releases and whether each connection is connected
	@$(MACAVPN) status

import: ## Add an Azure VPN profile to Tunnelblick: make import PROFILE=<azurevpnconfig.xml>
	@test -n "$(PROFILE)" || { echo "usage: make import PROFILE=<azurevpnconfig.xml>" >&2; exit 1; }
	$(MACAVPN) import "$(PROFILE)"

token: ## Sign in with the browser and renew the token now
	$(MACAVPN) token $(NAME)

connect: ## Sign in with the browser if needed, then connect in Tunnelblick
	$(MACAVPN) connect $(NAME)

disconnect: ## Disconnect in Tunnelblick
	$(MACAVPN) disconnect $(NAME)

test: ## Run the unit tests
	PYTHONPATH="$(CURDIR)" $(PYTHON) -m unittest discover -s tests -v

clean: ## Delete build/ (sources, OpenSSL, OpenVPN)
	rm -rf "$(BUILD)"
