#!/usr/bin/env bash
# Match the EasyTier v2.7.2 release layout, including Magisk's root layout.
set -euo pipefail
version=$(jq -er .version easytier-gui/src-tauri/tauri.conf.json)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
tag="v$version-dtls.$GITHUB_RUN_NUMBER"
echo "tag=$tag" >> "$GITHUB_OUTPUT"
mkdir dist-release
out="$PWD/dist-release"
for dir in artifacts/*; do
  name=$(basename "$dir")
  case "$name" in
    easytier-gui-*|easytier-mobile-android-*)
      for file in "$dir"/*; do
        test -s "$file"
        test ! -e "$out/${file##*/}"
        mv "$file" "$out/"
      done
      ;;
    *)
      chmod -R 755 "$dir"
      archive="$out/$name-$tag.zip"
      case "$name" in
        Easytier-Magisk)
          test -s "$dir/easytier-core"
          test -s "$dir/webroot/index.html"
          (cd "$dir" && zip -qr "$archive" .)
          ;;
        *)
          if [[ $name != easytier-web-dashboard ]]; then
            suffix=''
            if [[ $name == easytier-windows-* ]]; then
              suffix=.exe
              test -s "$dir/wintun.dll"
              test -s "$dir/Packet.dll"
            fi
            test -s "$dir/easytier-core$suffix"
            test -s "$dir/easytier-cli$suffix"
          fi
          (cd artifacts && zip -qr "$archive" "$name")
          ;;
      esac
      unzip -tq "$archive"
      ;;
  esac
done
export LC_ALL=C
sed -e "s/{version}/$version/g" -e "s/{tag}/$tag/g" .github/scripts/dtls-assets.txt | sort > expected.txt
test "$(wc -l < expected.txt)" -eq 34
cd dist-release
diff -u ../expected.txt <(find . -type f -printf '%P\n' | sort)
sha256sum * > SHA256SUMS
sha256sum -c SHA256SUMS
