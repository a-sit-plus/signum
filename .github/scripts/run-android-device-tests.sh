#!/usr/bin/env bash
# CI only, because it stops all Gradle and Kotlin daemons of the current user.
#
# Runs the managed device tests in two phases, so that the compiler and the emulators never compete for memory.
# gradle.properties allows the Gradle and the Kotlin daemon 10 GB each, which already exceeds the runner's 16 GB.
set -euo pipefail

if [ "${CI:-}" != "true" ]; then
  echo "This script is for CI. Locally, run ./gradlew pixelAVDAndroidDeviceTest" >&2
  exit 1
fi

# Phase 1: compile and package everything, without an emulator
./gradlew packageAndroidDeviceTest --scan

./gradlew --stop
pkill -f KotlinCompileDaemon || true

# If the runner dies anyway, the log shows whether it ran out of memory or disk
(while true; do
  echo "[resources] $(free -m | awk '/^Mem:/ {print "available " $7 " of " $2 " MB"}'), disk free $(df -h --output=avail . | tail -1 | tr -d ' ')"
  sleep 15
done) &
monitor=$!
trap 'kill "$monitor" 2>/dev/null || true' EXIT

# Phase 2: one emulator at a time, with a small Gradle heap
./gradlew pixelAVDAndroidDeviceTest --scan --max-workers=1 \
  "-Dorg.gradle.jvmargs=-Xmx4g -Dfile.encoding=UTF-8" \
  -Pandroid.experimental.testOptions.managedDevices.maxConcurrentDevices=1 \
  -Pandroid.experimental.testOptions.managedDevices.deviceLockTimeoutMinutes=0
