#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "$0")"

bash build.sh

mkdir -p target/test-classes

find src/test/java -name '*.java' -print0 |
    xargs -0 javac --release 21 \
    -cp target/classes \
    -d target/test-classes

java -cp target/classes:target/test-classes \
    firewall.FirewallAnalyzerTest

python3 tests/test_integration.py