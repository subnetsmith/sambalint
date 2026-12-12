#!/bin/sh
# Build and test sambalint with only a JDK (17 or newer). Output: sambalint.jar
set -e
cd "$(dirname "$0")"
BIN="${JAVA_HOME:+$JAVA_HOME/bin/}"

rm -rf build
"${BIN}javac" --release 17 -encoding UTF-8 -d build/test src/sambalint/*.java test/sambalint/*.java
"${BIN}java" -ea -cp build/test sambalint.Tests

"${BIN}javac" --release 17 -encoding UTF-8 -d build/classes src/sambalint/*.java
"${BIN}jar" --create --file sambalint.jar --main-class sambalint.Main -C build/classes .
echo "built sambalint.jar"
