# Pinned upstream sources. `make status` reports newer releases.
#
# To upgrade: set the new version and the SHA-256 of its release tarball
# (check the upstream GPG signature before trusting a new hash), then run
# `make build install`.
OPENVPN_VERSION := 2.7.8
OPENVPN_SHA256  := c070d1d2440b5a6fca6c2c68645c98cd492116ac36ef4f0946177115532c8e36
OPENSSL_VERSION := 3.5.9
OPENSSL_SHA256  := 603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a
