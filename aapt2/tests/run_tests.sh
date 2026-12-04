#!/bin/bash
set -euo pipefail

AAPT2="${1:-./aapt2}"
OUT="tests/out"
rm -rf "$OUT"
mkdir -p "$OUT/res/values" "$OUT/res/layout" "$OUT/assets" "$OUT/gen"

"$AAPT2" version

cat > "$OUT/AndroidManifest.xml" << 'EOF'
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.demo"
    android:versionCode="7"
    android:versionName="2.5">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="35" />
    <uses-permission android:name="android.permission.INTERNET" />
    <application android:label="@string/app_name" android:allowBackup="true">
        <activity android:name=".MainActivity" android:exported="true" />
    </application>
</manifest>
EOF

cat > "$OUT/res/values/strings.xml" << 'EOF'
<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">MiniApp</string>
    <color name="primary">#FF6200EE</color>
    <bool name="is_prod">true</bool>
    <integer name="max_items">42</integer>
</resources>
EOF

cat > "$OUT/res/layout/activity_main.xml" << 'EOF'
<?xml version="1.0" encoding="utf-8"?>
<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android"
    android:layout_width="match_parent"
    android:layout_height="match_parent"
    android:orientation="vertical">
    <TextView
        android:id="@+id/tv_hello"
        android:layout_width="wrap_content"
        android:layout_height="wrap_content"
        android:text="@string/app_name"
        android:textColor="@color/primary" />
</LinearLayout>
EOF

echo "hello asset" > "$OUT/assets/hello.txt"

"$AAPT2" compile --dir "$OUT/res" -o "$OUT/compiled.zip"
"$AAPT2" link --manifest "$OUT/AndroidManifest.xml" -o "$OUT/app.apk" \
    --java "$OUT/gen" --output-text-symbols "$OUT/R.txt" --proguard "$OUT/rules.pro" \
    -A "$OUT/assets" --min-sdk-version 24 --target-sdk-version 35 "$OUT/compiled.zip"

python3 tests/verify_apk.py "$OUT/app.apk"
grep -q "public static final int tv_hello = 0x7f" "$OUT/gen/com/example/demo/R.java"
grep -q "int id tv_hello 0x7f" "$OUT/R.txt"
grep -q "keep class com.example.demo.R" "$OUT/rules.pro"
echo "[PASS] R.java + R.txt + proguard rules + @+id resolution"

pkg=$("$AAPT2" dump packagename "$OUT/app.apk")
[ "$pkg" = "com.example.demo" ]
echo "[PASS] dump packagename: $pkg"

"$AAPT2" dump badging "$OUT/app.apk"
"$AAPT2" dump xmltree "$OUT/app.apk" res/layout/activity_main.xml | head -n 15

echo "All aapt2 tests passed!"
