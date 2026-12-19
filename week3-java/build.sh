#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "$0")"

mkdir -p target/classes

find src/main/java -name '*.java' -print0 |
    xargs -0 javac --release 21 -d target/classes

cp -R src/main/resources/. target/classes/

echo "Compiled Java application to target/classes."