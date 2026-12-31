#!/usr/bin/env bash
# Run before restoring any installation data.
set -euo pipefail
cd "${GITHUB_WORKSPACE:?}"
[[ "$(uname -s)" == Darwin && "${PROFILE:?}" =~ ^0[89]$ ]]
python3 -I -B build/check-outputs.py sources
python3 -I -B build/prepare-sheng-ufs-upgrade.py

export DEVELOPER_DIR=/Applications/Xcode_26.6.app/Contents/Developer
if [[ ! -d "$DEVELOPER_DIR" ]]; then
    DEVELOPER_DIR=$(find /Applications -maxdepth 1 -type d -name 'Xcode_26*.app' |
        sort -V | tail -1)/Contents/Developer
fi
if [[ ! -d "$DEVELOPER_DIR" ]]; then
    DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi
xcodebuild -version
xcrun --sdk iphoneos --show-sdk-version
printf 'DEVELOPER_DIR=%s\n' "$DEVELOPER_DIR" >> "${GITHUB_ENV:?}"

brew install dtc llvm lld cmake mtools ninja bison pkgconf rustup blacktop/tap/ipsw unifdef zstd openssl@3 glslang
llvm=$(brew --prefix llvm)
tools="$RUNNER_TEMP/uefi-toolchain"
mkdir "$tools"
for t in clang llvm-lib llvm-rc llvm-nm llvm-objcopy; do
    ln -s "$llvm/bin/$t" "$tools/$t"
done
ln -s "$(brew --prefix lld)/bin/lld-link" "$tools/lld-link"
for t in clang lld-link llvm-lib llvm-rc llvm-nm llvm-objcopy; do
    test -x "$tools/$t"
done
{
    printf 'CLANG_BIN=%s/\n' "$tools"
    printf 'NATIVE_METAL_DIR=%s/NativeMetal\n' "$PWD"
    printf 'UNIXNU_NATIVEMETAL_DIR=%s/NativeMetal\n' "$PWD"
} >> "$GITHUB_ENV"
printf '%s\n' "$HOME/.cargo/bin" "$(brew --prefix bison)/bin" >> "${GITHUB_PATH:?}"
channel=stable
if [[ -f NativeMetal/rust-toolchain.toml ]]; then
    channel=$(python3 -c 'import tomllib
with open("NativeMetal/rust-toolchain.toml","rb") as f:
    print(tomllib.load(f).get("toolchain",{}).get("channel","stable"))')
fi
rustup toolchain install "$channel" --profile minimal --component rust-src
rustup default "$channel"
for t in clang xcodebuild make git ninja cmake dtc fdtget fdtput aea compression_tool mformat mcopy ipsw unifdef zstd; do
    command -v "$t" >/dev/null || { echo "Missing build tool $t" >&2; exit 1; }
done

(
    cd device
    export UNIXNU_DEVICE="$PWD" UNIXNU_REQUIRE_FINGERPRINT_TA=1
    python3 scripts/download-sheng-firmware.py
    python3 scripts/extract-sheng-firmware.py --delete-archive
    python3 scripts/stage-fingerprint-firmware.py "$RUNNER_TEMP/sheng-fp-preflight"
)
python3 -I -B build/check-outputs.py firmware
