#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "$0")"

mkdir -p target/classes

if command -v javac >/dev/null 2>&1; then
    compiler=(javac --release 21)
else
    # Some Java 21 environments have the compiler module without the launcher.
    compiler=(java -m jdk.compiler/com.sun.tools.javac.Main -source 21 -target 21)
fi
find src/main/java -name '*.java' -print0 |
    xargs -0 "${compiler[@]}" -d target/classes

cp -R src/main/resources/. target/classes/

echo "Compiled Java application to target/classes."
