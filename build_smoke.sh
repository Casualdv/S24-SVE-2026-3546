#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/exynos-smoke.XXXXXX")"
trap 'find "${tmp}" -depth -delete' EXIT
cd -- "${root}"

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

"${clang_bin}" --target=aarch64-none-elf -c loader/start.S -o "${tmp}/start.o"
flags=(
    --target=aarch64-none-elf -Oz -flto -ffreestanding -nostdlib -fno-builtin
    -fno-stack-protector -fomit-frame-pointer -fno-unwind-tables
    -fno-asynchronous-unwind-tables -mgeneral-regs-only -fno-pic -fno-pie
    -fno-unroll-loops -ffunction-sections -fdata-sections -I. -Iloader
)
"${clang_bin}" "${flags[@]}" -c loader/smoke.c -o "${tmp}/smoke.o"
"${ld_bin}" -T link.ld --build-id=none --gc-sections \
    -o "${tmp}/loader_smoke.elf" "${tmp}/start.o" "${tmp}/smoke.o"
"${objcopy_bin}" -O binary -j .code "${tmp}/loader_smoke.elf" \
    "${tmp}/loader_smoke.bin"

install -m 0644 "${tmp}/loader_smoke.elf" loader_smoke.elf
install -m 0644 "${tmp}/loader_smoke.bin" loader_smoke.bin
sha256sum loader_smoke.bin
