# Usage: zig-cc.sh <cc|c++|ar> <zig-target> [args...]
# Lets Rust build scripts cross-compile C with zig. cc-rs passes clang/Apple flags that
# would override or conflict with zig's own target, so those are dropped.
mode="$1"
target="$2"
shift 2
if [ "$mode" = ar ]; then
  exec zig ar "$@"
fi
args=()
skip=0
for a in "$@"; do
  if [ "$skip" = 1 ]; then
    skip=0
    continue
  fi
  case "$a" in
    -arch | -target | -isysroot) skip=1 ;;
    -mmacosx-version-min=* | -miphoneos-version-min=* | --target=*) ;;
    *) args+=("$a") ;;
  esac
done
exec zig "$mode" -target "$target" "${args[@]}"
