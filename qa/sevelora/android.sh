#!/usr/bin/env bash
set -euo pipefail
mkdir -p qa-evidence
adb shell getprop ro.build.version.release | tee qa-evidence/android-version.txt
adb shell pm path com.android.chrome
adb shell dumpsys package com.android.chrome | grep -m1 'versionName=' | tee qa-evidence/chrome-version.txt
adb shell svc power stayon true
adb shell input keyevent 82
adb shell am set-debug-app --persistent com.android.chrome
export PLAYWRIGHT_MODULE="$RUNNER_TEMP/qa/node_modules/playwright"
export QA_BROWSER=android
export QA_MOBILE=true
export QA_LABEL='Android 13 emulator / native Chrome'
node qa/sevelora/playwright.cjs
