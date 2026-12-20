#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "$0")"

bash build.sh

mkdir -p target/test-classes

if command -v javac >/dev/null 2>&1; then
    compiler=(javac --release 21)
else
    compiler=(java -m jdk.compiler/com.sun.tools.javac.Main -source 21 -target 21)
fi
find src/test/java -name '*.java' -print0 |
    xargs -0 "${compiler[@]}" \
    -cp target/classes \
    -d target/test-classes

java -cp target/classes:target/test-classes \
    firewall.FirewallAnalyzerTest

python3 tests/test_integration.py
