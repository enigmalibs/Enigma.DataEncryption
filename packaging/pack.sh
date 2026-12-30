#!/usr/bin/env bash
#
# Builds the NuGet package of Enigma.DataEncryption into artifacts/, at the root of the repository.
# Runs, from wherever it is started:
#
#   1. git clean -dxf    deletes every file git does not track, ignored ones included
#                        (bin/, obj/, artifacts/, .vs/, and any new file not yet added)
#   2. dotnet pack       the library in Release
#
# The version is the <Version> of the project. It pushes nothing: docs/RELEASE.md has the rest of a
# release.
#
# git and the .NET 10 SDK must be on the PATH. Everything is checked before anything is deleted.

set -euo pipefail

readonly library=Enigma.DataEncryption

fail() {
    echo "pack: $1" >&2
    exit 1
}

step() {
    printf '\n==> %s\n' "$1"
}

# Resolved from this script rather than the current directory, so it runs from anywhere.
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly root
readonly project="$root/src/$library/$library.csproj"

command -v git > /dev/null || fail 'git is not on the PATH.'
command -v dotnet > /dev/null || fail 'dotnet is not on the PATH: install the .NET 10 SDK.'

# In a copy without its own .git, inside another repository, git clean would delete the sources.
prefix=$(git -C "$root" rev-parse --show-prefix 2> /dev/null) || fail "$root is not a git repository."
[[ -z $prefix ]] || fail "$root is not the root of its git repository."

version=$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' "$project")
[[ -n $version ]] || fail "$library.csproj has no <Version>."

# dotnet takes the SDK version from the global.json above the current directory, which git clean may
# also be about to delete.
cd -- "$root"

step 'Cleaning the repository: git clean -dxf'
git clean -dxf

step "Packing $library $version"
dotnet pack "$project" -c Release -o "$root/artifacts"

step "Package in $root/artifacts"
ls -1 "$root/artifacts"
