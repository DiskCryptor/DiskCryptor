# Build EFI Bootloader

How to build the DiskCryptor EFI bootloader.

## Current CI build

For the version of EDK II used on `master`, see [the CI workflow](../.github/workflows/main.yml)
and [ci_get_edk2.cmd](../DcsPkg/ci_get_edk2.cmd). CI uses `edk2-stable202511`
and Visual Studio 2022 Enterprise. The manual checkout below uses the older
`edk2-stable201911` tag.

On a clean Windows build machine with the CI toolchain, run these commands from
the DiskCryptor repository root. The first script clones EDK II next to the
DiskCryptor directory and builds BaseTools. The second uses the bundled NASM
and applies the project's EDK II patches. Choose one release target per checkout.

    DcsPkg\ci_get_edk2.cmd
    DcsPkg\ci_build_dcs.cmd X64Rel

For ARM64, use `DcsPkg\ci_build_dcs.cmd A64Rel` in place of the last command.

## Manual build with EDK II 2019

### Install Tools

Install the requirements for the EFI Software Development Kit (EDK II) as described in the [tutorial][1]:

- Install Python >= 3.7
- Install Visual Studio (2015-2019 recommended)
- Install NASM to `C:\nasm\`

### Checkout Code

Run the following commands in your source code directory (e.g. `D:\Git`):

    git clone https://github.com/DiskCryptor/DiskCryptor.git
    git clone --no-checkout https://github.com/tianocore/edk2
    cd edk2
    git checkout -b branch-201911 edk2-stable201911
    git submodule update --init --recursive

### Setup EDK

This step builds some internal build tools. It is only required once.

Run the following commands in the edk2 directory. Replace `VS2019` by the Visual Studio version of your choice.

    set NASM_PREFIX=C:\nasm\
    edksetup.bat Rebuild VS2019

### Build Bootloader

Run the following commands in your favored build directory (e.g. `D:\Build\DiskCryptor`). The binaries will be copied to the `Export` subdirectory (e.g. `D:\Build\DiskCryptor\Export`).

Build debug configuration (x64):

    D:\Git\DiskCryptor\DcsPkg\MkDbg.cmd

Build release configuration (x64):

    D:\Git\DiskCryptor\DcsPkg\MkRel.cmd

Alternatively you can open an interactive command prompt and build individual configurations by calling:

    D:\Git\DiskCryptor\DcsPkg\OpenEnv.cmd
    dcs_bld.bat X64
    dcs_bld.bat X64Rel
    dcs_bld.bat IA32
    dcs_bld.bat IA32Rel

The working directories and other parameters can be customized by setting environment variables. Have a look at `DcsPkg\setenv.bat`.


[1]: https://github.com/tianocore/tianocore.github.io/wiki/Getting-Started-with-EDK-II
