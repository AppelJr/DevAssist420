#!/usr/bin/env bash
# DevAssist420 iOS project verifier/builder. Read-only unless Xcode build outputs are generated.
set -Eeuo pipefail

ACTION="${1:-verify}"
PROJECT="${DEVASSIST420_XCODE_PROJECT:-DevAssist420-iOS.xcodeproj}"
SCHEME="${DEVASSIST420_XCODE_SCHEME:-DevAssist420-iOS}"
INFO_PLIST="${DEVASSIST420_INFO_PLIST:-DevAssist420-iOS/Info.plist}"
DESTINATION="${DEVASSIST420_XCODE_DESTINATION:-generic/platform=iOS Simulator}"

case "$ACTION" in
  verify|status|build) ;;
  *)
    printf 'status=FAIL_RECOVERABLE\n' >&2
    printf 'usage=%s {verify|status|build}\n' "$0" >&2
    printf '%s\n' 'recovery=Run verify to inspect the checked-in project or build on a macOS host with Xcode.' >&2
    exit 2
    ;;
esac

if [[ ! -d "$PROJECT" ]]; then
  printf 'status=FAIL_RECOVERABLE\n' >&2
  printf 'missing_project=%s\n' "$PROJECT" >&2
  printf '%s\n' 'next=Restore or generate the canonical Xcode project; no files were changed.' >&2
  exit 3
fi
if [[ ! -f "$PROJECT/project.pbxproj" ]]; then
  printf 'status=FAIL_RECOVERABLE\n' >&2
  printf 'missing_project_file=%s/project.pbxproj\n' "$PROJECT" >&2
  printf '%s\n' 'next=Restore a valid project.pbxproj; no files were changed.' >&2
  exit 3
fi
if [[ ! -f "$INFO_PLIST" ]]; then
  printf 'status=FAIL_RECOVERABLE\n' >&2
  printf 'missing_info_plist=%s\n' "$INFO_PLIST" >&2
  printf '%s\n' 'next=Correct INFOPLIST_FILE to the checked-in plist path; no files were changed.' >&2
  exit 3
fi

printf 'project=%s\n' "$PROJECT"
printf 'scheme=%s\n' "$SCHEME"
printf 'info_plist=%s\n' "$INFO_PLIST"

if ! command -v xcodebuild; then
  printf '%s\n' 'status=NOT_RUN'
  printf '%s\n' 'reason=xcodebuild is unavailable on this host.'
  printf '%s\n' 'next=Run this command on macOS with Xcode installed.'
  if [[ "$ACTION" == "build" ]]; then exit 6; fi
  exit 0
fi

xcodebuild -list -project "$PROJECT"

if [[ "$ACTION" == "build" ]]; then
  xcodebuild \
    -project "$PROJECT" \
    -scheme "$SCHEME" \
    -destination "$DESTINATION" \
    CODE_SIGNING_ALLOWED=NO \
    build
  printf '%s\n' 'status=PASS_BUILD'
else
  printf '%s\n' 'status=PASS_PROJECT_DISCOVERY'
fi
