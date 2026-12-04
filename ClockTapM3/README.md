# Clock Tap M3 (Material 3 test project)

Same app as ClockTap, using Material 3 (`Theme.Material3.DayNight`, MaterialButton,
MaterialCardView) and AppCompat from Google Maven.

    cd ClockTapM3
    gradle assembleRelease          # needs network for the first run (or a populated ~/.m2)
    gradle dependencies             # prints the resolved tree

## Status: UNTESTED - expected to fail with the current toolchain
It could not be built here (no network, so no Material/AppCompat AARs). Known blockers:

* **aapt2**: has no `<style>`/`<attr>`/`<declare-styleable>`/theme-attribute support, so it cannot
  link `Theme.Material3.*` or the thousands of library styles/attrs in the Material and AppCompat AARs.
* **d8**: no `invokedynamic` (lambdas) desugaring, no `tableswitch`/`lookupswitch`, no `dup_x2`/`dup2_x1`/
  `dup2_x2`/`swap`/`wide`/`multianewarray`. Material and AndroidX use all of these.
* **No multidex**: Material + AppCompat + their dependencies exceed one dex file's 65,536 method limit.
* **javac**: no generics, annotations or lambdas, so it cannot parse many library signatures.
* The manifest merger is a text-level subset (permissions, features, components).
