# Examples

* `m2repo/`      - tiny local Maven repo (corelib 1.0 jar, uilib 2.0 aar with res/assets/manifest/.so, bom 1.0)
* `MultiModule/` - standard layout: :app + :greeter library module, BOM + version-less dependency, local libs/ jar,
                   AAR with jni .so, signingConfig, namespace without package= in the manifest

    cd examples/MultiModule
    GRADLE_REPOS=$PWD/../m2repo gradle assembleDebug --offline
    gradle dependencies
(`$HOME/platforms/android-35/android.jar` is required; the sample code only uses a few Android classes.)
