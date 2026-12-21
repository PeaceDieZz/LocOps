#!/usr/bin/env bash
# LocOps WSL Linux Environment Setup Script (Ubuntu)
# Prepares build dependencies, Node.js, pnpm, and Rust stable in Ubuntu WSL
#
# Usage:
#   bash tools/scripts/setup-wsl-linux.sh
#

set -euo pipefail

echo ">>> Updating apt package lists and installing native dependencies..."
sudo apt-get update
sudo apt-get install -y \
  build-essential \
  curl \
  wget \
  file \
  libssl-dev \
  libxdo-dev \
  libayatana-appindicator3-dev \
  librsvg2-dev \
  libwebkit2gtk-4.1-dev

# Install Node.js (v22 LTS) if missing
if ! command -v node >/dev/null 2>&1; then
  echo ">>> Installing Node.js LTS..."
  curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
  sudo apt-get install -y nodejs
fi

# Install pnpm if missing
if ! command -v pnpm >/dev/null 2>&1; then
  echo ">>> Installing pnpm..."
  sudo npm install -g pnpm
fi

# Install Rust stable if missing
if ! command -v rustup >/dev/null 2>&1; then
  echo ">>> Installing Rust via rustup..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
  source "$HOME/.cargo/env"
fi

# Ensure rustfmt and clippy components are installed
rustup component add rustfmt clippy

echo ">>> Verifying toolchain versions..."
node -v
pnpm -v
rustc --version
cargo --version

echo ">>> Environment setup complete. You can now execute: bash tools/scripts/check-all.sh"
