# Clock Tap M3 (Material 3 test project)

A self-contained Android app built entirely with the proSdk minimal toolchain
(no Android Studio, no Gradle daemon, no external library dependencies). It
targets Android API 37 and uses a Material 3-inspired color/theme design with
only Android framework widgets (`Button`, `TextView`, `LinearLayout`) and
`android.app.Activity`.

Material 3 design
-----------------
* `res/values/colors.xml`      - Material 3 tonal palette (primary, surface,
  on-surface, outline, ...).
* `res/values/themes.xml`      - `Theme.ClockTapM3` (Material 3 theme).
* `res/layout/activity_main.xml` - clock card surface, tap / reset buttons,
  all colored with the Material 3 palette.
* `res/values/strings.xml`     - app strings and content descriptions.

Build
-----
```sh
cd ClockTapM3
export ANDROID_TOOLS_DIR=$HOME/android-sdk/tools/latest
gradle assembleRelease        # builds + signs build/app-release.apk
gradle assembleDebug
gradle dependencies           # prints the resolved tree
gradle tasks
gradle clean
```

The proSdk toolchain (`javac`, `d8`, `aapt2`, `zipaligner`, `apksigner`,
`gradle`) ships prebuilt `arm64` binaries, so this example also builds on
Android arm64 / Termux. On other systems build the host tools first with
`make` (from the repo root).

Requirements
------------
* An Android platform `android.jar`, e.g.
  `$HOME/platforms/android-37/android.jar` (or set `ANDROID_JAR`, or use
  `$ANDROID_HOME/platforms/android-37.*/android.jar`).
* The proSdk tools installed via `sh install.sh` (or `make install`).

Tests
-----
Pure-Java unit tests (no Android) under `test/`, runnable with the proSdk
`javac` + any JVM:

```sh
cd ClockTapM3/test
../../javac/javac -d out com/example/clocktapm3/test/*.java
java -cp out com.example.clocktapm3.test.TapCounterTest
java -cp out com.example.clocktapm3.test.ClockFormatterTest
```

Status
------
BUILDABLE with the proSdk minimal toolchain. targetSdk 37, minSdk 24.
