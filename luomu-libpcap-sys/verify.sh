#!/bin/sh

set -e

VALIDSIG="1F166A5742ABB9E0249A8D30E089DEF1D9C15D0D"

if [ -z "$1" ]; then
    echo "$0 libpcap-<version>.tar.xz"
    exit 1
fi

GNUPGHOME=$(mktemp -d)
export GNUPGHOME

# Kill all agents left behind and remove temp dir
trap 'gpgconf --kill all >/dev/null 2>&1 ; rm -rf "${GNUPGHOME}"' EXIT INT TERM

gpg --batch --quiet --import signing-key.asc
gpg --verify --status-fd 1 "$1.sig" 2>/dev/null | grep -q "^\[GNUPG:\] VALIDSIG ${VALIDSIG}"
