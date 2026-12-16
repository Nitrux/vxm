#!/usr/bin/env bash

# SPDX-License-Identifier: BSD-3-Clause
# Copyright 2024-2025 <Nitrux Latinoamericana S.C. <hello@nxos.org>>


# -- Exit on errors.

set -euo pipefail


# -- Check if running as root.

if [ "$EUID" -ne 0 ]; then
    APT_COMMAND="sudo apt"
else
    APT_COMMAND="apt"
fi


# -- Install build packages.

$APT_COMMAND update -q
$APT_COMMAND install -y --no-install-recommends \
    appstream \
    automake \
    autotools-dev \
    build-essential \
    clang \
    cmake \
    curl \
    devscripts \
    equivs \
    extra-cmake-modules \
    gettext \
    gnupg2 \
    libkf6config-dev \
    libkf6coreaddons-dev \
    libkf6i18n-dev \
    libkf6notifications-dev \
    libkf6windowsystem-dev \
    libspice-client-glib-2.0-dev \
    libspice-protocol-dev \
    libxcb-icccm4-dev \
    libxcb-shape0-dev \
    lintian \
    pkg-config \
    qt6-base-dev \
    qt6-declarative-dev \
    qt6-multimedia-dev \
    qt6-svg-dev


# -- Add MauiKit packages from our repository.

$APT_COMMAND install -y --no-install-recommends ca-certificates

if [ "$EUID" -ne 0 ]; then
    PRIVILEGE_COMMAND="sudo"
else
    PRIVILEGE_COMMAND=""
fi

$PRIVILEGE_COMMAND mkdir -p /etc/apt/keyrings
curl -fsSL https://packagecloud.io/nitrux/mauikit/gpgkey | $PRIVILEGE_COMMAND gpg --batch --yes --dearmor -o /etc/apt/keyrings/nitrux-mauikit.gpg

$PRIVILEGE_COMMAND tee /etc/apt/sources.list.d/nitrux-mauikit.sources > /dev/null <<'EOF'
Types: deb
Description: Nitrux MauiKit Repo
URIs: https://packagecloud.io/nitrux/mauikit/debian/
Suites: duke
Components: main
Signed-By: /etc/apt/keyrings/nitrux-mauikit.gpg
Enabled: yes
EOF

$APT_COMMAND update -q
$APT_COMMAND install -y --no-install-recommends mauikit mauikit-filebrowsing
