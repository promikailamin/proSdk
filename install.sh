#!/usr/bin/env sh
set -eu

DEST="${1:-$HOME/android-sdk/tools/latest}"
PARENT="$(dirname "$DEST")"
mkdir -p "$DEST" "$PARENT"

cp javac/javac kotlinc/kotlinc d8/d8 aapt2/aapt2 zipaligner/zipaligner apksigner/apksigner "$DEST/"
chmod +x "$DEST/javac" "$DEST/kotlinc" "$DEST/d8" "$DEST/aapt2" "$DEST/zipaligner" "$DEST/apksigner"

cp gradle/gradle .
chmod +x ./gradle

if [ -f keystore.jks ] && [ ! -f "$PARENT/keystore.jks" ]; then
    cp keystore.jks "$PARENT/keystore.jks"
fi

echo "Installed 6 tools to $DEST (default keystore: $PARENT/keystore.jks) and gradle to $(pwd)/gradle:"
ls -lh "$DEST" ./gradle
