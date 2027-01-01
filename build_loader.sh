#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

(( $# == 4 )) && [[ "$1" == --soc ]] || {
    echo "usage: $0 --soc {s5e8825,s5e9925,s5e9945} BL PIT" >&2
    exit 2
}
soc="$2"
case "${soc}" in
    s5e8825|s5e9925|s5e9945) ;;
    *)
        echo "invalid SoC: ${soc}" >&2
        exit 2
        ;;
esac

python_bin="${PYTHON:-python3}"
clang_bin="${CLANG:-clang}"
ld_bin="${LD_LLD:-ld.lld}"
objcopy_bin="${LLVM_OBJCOPY:-llvm-objcopy}"
for tool in "${python_bin}" "${clang_bin}" "${ld_bin}" "${objcopy_bin}"; do
    command -v "${tool}" >/dev/null || {
        echo "missing tool: ${tool}" >&2
        exit 1
    }
done

root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
bl="$(realpath -- "$3")"
pit="$(realpath -- "$4")"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/exynos-loader.XXXXXX")"
trap 'find "${tmp}" -depth -delete' EXIT
cd -- "${root}"

loader_mode="${LOADER_MODE:-0}"
case "${loader_mode}" in
    0|1|3) ;;
    2)
        [[ "${I_UNDERSTAND_FUSE:-0}" == "1" ]] || {
            echo "LOADER_MODE=2 is the irreversible fuse/flash build; set I_UNDERSTAND_FUSE=1 explicitly" >&2
            exit 3
        }
        ;;
    *)
        echo "invalid LOADER_MODE: ${loader_mode} (expected 0 probe, 1 verify, 2 apply, 3 otp-probe)" >&2
        exit 2
        ;;
esac

"${python_bin}" resolve.py --soc "${soc}" "${bl}"
"${python_bin}" loader/bundle.py --soc "${soc}" \
    "${bl}" "${pit}" loader/bundle.bin loader/bundle_expected.h

"${clang_bin}" --target=aarch64-none-elf -c loader/start.S -o "${tmp}/start.o"
flags=(
    --target=aarch64-none-elf -Oz -flto -ffreestanding -nostdlib -fno-builtin
    -fno-stack-protector -fomit-frame-pointer -fno-unwind-tables
    -fno-asynchronous-unwind-tables -mgeneral-regs-only -fno-pic -fno-pie
    -fno-unroll-loops -ffunction-sections -fdata-sections -I. -Iloader
    -DLOADER_MODE="${loader_mode}U"
)
"${clang_bin}" "${flags[@]}" -c loader/payload.c -o "${tmp}/payload.o"
"${clang_bin}" "${flags[@]}" -c loader/lzma_dec.c -o "${tmp}/lzma.o"
"${ld_bin}" -T link.ld --build-id=none --gc-sections \
    -o "${tmp}/loader.elf" "${tmp}/start.o" "${tmp}/payload.o" "${tmp}/lzma.o"
"${objcopy_bin}" -O binary -j .code "${tmp}/loader.elf" "${tmp}/loader.bin"

cc -O2 -Iloader loader/lzma_host.c loader/lzma_dec.c -o "${tmp}/lzma"
# python3 loader/check.py "${tmp}/loader.elf" "${tmp}/loader.bin" "${tmp}/lzma" "${tmp}"

install -m 0644 "${tmp}/loader.elf" loader.elf
install -m 0644 "${tmp}/loader.bin" loader.bin
sha256sum loader.bin loader/bundle.bin
