#!/bin/bash
set -euo pipefail

D8="${1:-./d8}"
JAVAC="../javac/javac"
OUT="tests/out"
rm -rf "$OUT"
mkdir -p "$OUT"

ver=$("$D8" --version)
echo "Version: $ver"

cat > "$OUT/Helper.java" << 'EOF'
package com.example.app;
public class Helper {
    private long secret = 100L;
    public double compute(int n) {
        double sum = 0.0;
        for (int i = 0; i < n; i++) sum += (double) i * 1.5;
        return sum + (double) secret;
    }
}
EOF

cat > "$OUT/Demo.java" << 'EOF'
package com.example.app;
public class Demo {
    private int count;
    public Demo(int c) { this.count = c; }
    public int add(int x) { return this.count + x; }
    public static void main(String[] args) {
        Helper h = new Helper();
        int[] arr = new int[4];
        try {
            arr[0] = (int) h.compute(3);
        } catch (Exception e) {
            arr[0] = -1;
        }
        System.out.println("val=" + arr[0]);
    }
}
EOF

"$JAVAC" -d "$OUT/classes" "$OUT/Helper.java" "$OUT/Demo.java"

# 1. API levels 035 .. 041 with directory input
for pair in "14:035" "24:037" "26:038" "28:039" "30:040" "35:041"; do
    api="${pair%%:*}"
    dexv="${pair##*:}"
    mkdir -p "$OUT/api_$api"
    stdout=$("$D8" --release --min-api "$api" --output "$OUT/api_$api" "$OUT/classes")
    if [ -n "$stdout" ]; then
        echo "[FAIL] Expected quiet output, got: $stdout"
        exit 1
    fi
    python3 tests/verify_dex.py "$OUT/api_$api/classes.dex" "$dexv"
done

# 2. Obfuscation + Package Randomizer + ProGuard mapping.txt + @argfile
cat > "$OUT/d8_args.txt" << EOF
--min-api 35
--obfuscate
--randomize-pkg
--seed 42
--pg-map-output $OUT/mapping.txt
--output $OUT/obf.jar
$OUT/classes
EOF
"$D8" "@$OUT/d8_args.txt"
unzip -o -q "$OUT/obf.jar" -d "$OUT/obf_unzipped"
python3 tests/verify_dex.py "$OUT/obf_unzipped/classes.dex" "041"
grep -q "com/example/app/Demo ->" "$OUT/mapping.txt"
echo "[PASS] Obfuscation + Randomizer + mapping.txt + @argfile"

# 3. Multi-dex
mkdir -p "$OUT/multidex"
"$D8" --min-api 35 --multi-dex --output "$OUT/multidex" "$OUT/classes"
python3 tests/verify_dex.py "$OUT/multidex/classes.dex" "041"
python3 tests/verify_dex.py "$OUT/multidex/classes2.dex" "041"

# 4. File-per-class
mkdir -p "$OUT/perclass"
"$D8" --min-api 35 --file-per-class --output "$OUT/perclass" "$OUT/classes"
python3 tests/verify_dex.py "$OUT/perclass/com_example_app_Demo.dex" "041"

echo "All d8 tests passed!"
