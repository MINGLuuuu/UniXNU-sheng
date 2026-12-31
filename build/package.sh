#!/usr/bin/env bash
# Only the sealed upgrade may be uploaded. Keep the build log off the public runner log.
set +x
set -euo pipefail
umask 077
cd "${GITHUB_WORKSPACE:?}"
[[ "$(uname -s)" == Darwin && "${PROFILE:?}" == 08 ]]
[[ "${UNIXNU_UNIQUE_CHIP_ID:-}" =~ ^[a-fA-F0-9]{8}$ ]] || exit 1
export UNIXNU_REQUIRE_FINGERPRINT_TA=1
python3 -I -B build/check-outputs.py restored
echo 'Building the pinned macOS 27.3 release for sheng, 16K, 12 GB.'
if ! (cd device && bash scripts/package.sh --os macos --page-size 16k --ram 12gb \
        --gpu-backend native --unixnu ../UniXNU --uefi ../uefi-sheng) >/dev/null 2>&1; then
    echo 'The sheng build failed. No raw output will be published.' >&2
    exit 1
fi
unset UNIXNU_UNIQUE_CHIP_ID
python3 -I -B build/check-outputs.py seal "$(brew --prefix openssl@3)/bin/openssl"
