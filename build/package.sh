#!/usr/bin/env bash
# Only the sealed upgrade may be uploaded. Keep the build log off the public runner log.
set +x
set -euo pipefail
umask 077
cd "${GITHUB_WORKSPACE:?}"
[[ "$(uname -s)" == Darwin && "${PROFILE:?}" =~ ^0[89]$ ]]
[[ "${UNIXNU_UNIQUE_CHIP_ID:-}" =~ ^[a-fA-F0-9]{8}$ ]] || exit 1
export UNIXNU_REQUIRE_FINGERPRINT_TA=1
python3 -I -B build/check-outputs.py restored
echo 'Building the pinned macOS 27.3 release for sheng, 16K, 12 GB.'
# Only fixed labels may leave this pipeline. pipefail preserves the builder's exit status.
if ! summary=$(
    (cd device && bash scripts/package.sh --os macos --page-size 16k --ram 12gb \
        --gpu-backend native --unixnu ../UniXNU --uefi ../uefi-sheng) 2>&1 |
    LC_ALL=C awk '
        BEGIN { stage = "setup"; issue = "unclassified" }
        /^== step deps$/       { stage = "dependencies" }
        /^== step preflight$/  { stage = "preflight" }
        /^== step patches$/    { stage = "patches" }
        /^== step build$/      { stage = "build" }
        /^== ipsw:/            { stage = "system image" }
        /^== kernel:/          { stage = "kernel" }
        /^== package:/         { stage = "package" }
        /^== firmware:/        { stage = "firmware" }
        /^== payload$/         { stage = "payload" }
        /^== step pack$/       { stage = "packing" }
        /^== bootimg$/         { stage = "boot image" }
        /^== step verify$/     { stage = "verification" }
        /compiler\/linker errors|fatal error:|undefined symbol/ { issue = "compiler or linker" }
        /HTTP Error|timed out|Connection reset|curl: /          { issue = "download" }
        /No space left on device/                              { issue = "disk space" }
        /No preserved Data seed|Saved Data seed differs/       { issue = "installation seed" }
        END { print stage " (" issue ")" }'
); then
    printf 'Sheng build failed during %s. No raw output will be published.\n' "$summary" >&2
    exit 1
fi
unset UNIXNU_UNIQUE_CHIP_ID
python3 -I -B build/check-outputs.py seal "$(brew --prefix openssl@3)/bin/openssl"
