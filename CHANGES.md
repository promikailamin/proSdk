# Changes
- Added `ProSdkMaterial3` (Material 3 app built entirely with the proSdk toolchain) and `Material3Showcase` (latest Material Components built with AGP), plus `.github/workflows/build.yml` that builds and verifies both APKs.
- d8: multi-dex split by 65k type/method/field/proto limits (was by class count); duplicate classes dropped; superclasses/interfaces ordered first; proto lookup uses a hash table (was linear).
- gradle: removes stale build/gen, build/classes and old apks every run; library R.java generated from each library's R.txt (full-copy fallback); `[tag]` prefixes removed; durations printed like `1H 23M 54S`; `BUILD SUCCESSFUL IN ...`.
- Rebuild everything from source (prebuilt *-arm64 binaries in the old zip were older than the source): `make arm64` on the phone (needs gcc, zlib, openssl headers for apksigner), then `sh install.sh`.
- d8: module-info.class and everything under META-INF/ (multi-release copies) are no longer dexed. A class named "module-info" is an invalid dex class name; ART rejects the whole dex file, which makes classes like androidx.startup.InitializationProvider "not found".
- javac: inherited fields are resolved through the superclass chain (e.g. `Snackbar.LENGTH_LONG`); lambda target types are found from inherited setter methods (e.g. `MaterialSwitch.setOnCheckedChangeListener`). Added regression coverage.
- gradle: `${applicationId}` placeholders in merged library manifests are expanded, so library permissions/components get the real application id.
- build workflow: replaced the real SDK/JDK/AGP setup with the proSdk toolchain; the full Material 3 showcase (Material Components 1.14.0, AppCompat 1.8.0, `targetSdk 37`) now builds, verifies and releases through proSdk.
