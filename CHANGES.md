# Changes
- ClockTapM3: self-contained Material 3 example app now builds with the minimal
  proSdk toolchain, targets Android API 37 (minSdk 24), uses only Android
  framework widgets plus Material 3 colors/theme, includes pure-Java unit tests
  under `test/`, and builds offline (no external appcompat/material AARs).
- d8: multi-dex split by 65k type/method/field/proto limits (was by class count); duplicate classes dropped; superclasses/interfaces ordered first; proto lookup uses a hash table (was linear).
- gradle: removes stale build/gen, build/classes and old apks every run; library R.java generated from each library's R.txt (full-copy fallback); `[tag]` prefixes removed; durations printed like `1H 23M 54S`; `BUILD SUCCESSFUL IN ...`.
- Rebuild everything from source (prebuilt *-arm64 binaries in the old zip were older than the source): `make arm64` on the phone (needs gcc, zlib, openssl headers for apksigner), then `sh install.sh`.
- d8: module-info.class and everything under META-INF/ (multi-release copies) are no longer dexed. A class named "module-info" is an invalid dex class name; ART rejects the whole dex file, which makes classes like androidx.startup.InitializationProvider "not found".
