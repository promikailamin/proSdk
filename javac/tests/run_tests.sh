#!/bin/bash
set -euo pipefail

JAVAC="${1:-./javac}"
OUT="tests/out"
rm -rf "$OUT"
mkdir -p "$OUT"

pass=0
fail=0

run_case() {
    local name="$1"
    local main_cls="$2"
    local expected="$3"
    shift 3
    "$JAVAC" -d "$OUT" "$@"
    local actual
    actual=$(java -cp "$OUT" "$main_cls")
    if [ "$actual" = "$expected" ]; then
        echo "[PASS] $name"
        pass=$((pass + 1))
    else
        echo "[FAIL] $name"
        echo "  Expected: $expected"
        echo "  Actual:   $actual"
        fail=$((fail + 1))
    fi
}

# 1. Hello & CLI flags
"$JAVAC" -version
cat > "$OUT/Hello.java" << 'EOF'
public class Hello {
    public static void main(String[] args) {
        System.out.println("Hello from javac!");
    }
}
EOF
run_case "HelloWorld" "Hello" "Hello from javac!" "$OUT/Hello.java"

# 2. Primitives, Math, Strings, Control Flow
cat > "$OUT/CoreTest.java" << 'EOF'
public class CoreTest {
    static int fact(int n) {
        if (n <= 1) return 1;
        return n * fact(n - 1);
    }

    public static void main(String[] args) {
        int sum = 0;
        for (int i = 1; i <= 10; i++) {
            if (i % 2 == 0) continue;
            sum += i;
        }
        int[] arr = {10, 20, 30, 40};
        int arrSum = 0;
        for (int x : arr) {
            arrSum += x;
        }
        int sw = 2;
        String swRes = "";
        switch (sw) {
            case 1: swRes = "one"; break;
            case 2: swRes = "two"; break;
            default: swRes = "other"; break;
        }
        long big = 100000L * 100000L;
        double root = Math.sqrt(144.0);
        String msg = "sum=" + sum + ",arr=" + arrSum + ",fact=" + fact(5) + ",sw=" + swRes + ",big=" + big + ",root=" + (int)root;
        System.out.println(msg.toUpperCase());
    }
}
EOF
run_case "CoreFeatures" "CoreTest" "SUM=25,ARR=100,FACT=120,SW=TWO,BIG=10000000000,ROOT=12" "$OUT/CoreTest.java"

# 3. Multi-file + Package + OOP + Exceptions
mkdir -p "$OUT/src/demo"
cat > "$OUT/src/demo/Counter.java" << 'EOF'
package demo;

public class Counter {
    private int val;
    public static int instances = 0;

    public Counter(int start) {
        this.val = start;
        instances++;
    }

    public void add(int x) {
        this.val += x;
    }

    public int get() {
        return this.val;
    }
}
EOF

cat > "$OUT/src/demo/App.java" << 'EOF'
package demo;

public class App {
    public static void main(String[] args) {
        Counter c1 = new Counter(10);
        c1.add(5);
        Counter c2 = new Counter(20);
        int caught = 0;
        try {
            if (c1.get() == 15) {
                throw new RuntimeException("boom");
            }
        } catch (RuntimeException e) {
            caught = 1;
        } finally {
            caught += 10;
        }
        System.out.println(c1.get() + ":" + c2.get() + ":" + Counter.instances + ":" + caught);
    }
}
EOF
run_case "MultiFilePackageOOP" "demo.App" "15:20:2:11" "$OUT/src/demo/Counter.java" "$OUT/src/demo/App.java"

# 4. Modern Java 10-21: var, Text Blocks, Records, Enums, Switch Expressions, Pattern Matching, Iterable foreach
cat > "$OUT/ModernJava.java" << 'EOF'
import java.util.ArrayList;

enum Color {
    RED, GREEN, BLUE
}

record Point(int x, int y) {
}

public class ModernJava {
    public static void main(String[] args) {
        var p = new Point(3, 4);
        var c = Color.GREEN;
        var tb = """
            hi
            java""";

        var sw = switch ("b") {
            case "a", "b" -> 10;
            case "c" -> { yield 20; }
            default -> 0;
        };

        Object obj = "hello";
        int plen = 0;
        if (obj instanceof String s && s.length() > 3) {
            plen = s.length();
        }

        var list = new ArrayList();
        list.add(10);
        list.add(20);
        int lsum = 0;
        for (var item : list) {
            lsum += (int) item;
        }

        assert lsum == 30 : "bad sum";
        System.out.println(p.toString() + "|" + c.name() + ":" + c.ordinal() + "|" + sw + "|" + plen + "|" + lsum + "|" + tb.replace('\n', '/'));
    }
}
EOF
run_case "ModernJava8to21" "ModernJava" "Point[x=3, y=4]|GREEN:1|10|5|30|hi/java" "$OUT/ModernJava.java"

# 5. Java 25 Compact Source File & Instance Main + IO.println (JEP 512)
cat > "$OUT/CompactMain.java" << 'EOF'
int greetVal = 25;

void main() {
    var _ = 123;
    IO.println("Java-" + greetVal + "-Compact!");
}
EOF
run_case "Java25CompactMain" "CompactMain" "Java-25-Compact!" "$OUT/CompactMain.java"

# 6. Incremental classpath compilation (-cp)
cat > "$OUT/IncUser.java" << 'EOF'
import demo.Counter;
public class IncUser {
    public static void main(String[] args) {
        Counter c = new Counter(42);
        c.add(8);
        System.out.println(c.get());
    }
}
EOF
"$JAVAC" -cp "$OUT" -d "$OUT" "$OUT/IncUser.java"
actual_inc=$(java -cp "$OUT" IncUser)
if [ "$actual_inc" = "50" ]; then
    echo "[PASS] IncrementalClasspath"
    pass=$((pass + 1))
else
    echo "[FAIL] IncrementalClasspath (got $actual_inc)"
    fail=$((fail + 1))
fi

# 7. Nested Classes/Interfaces, Anonymous Classes, Lambdas, and Method References
cat > "$OUT/FeaturesTest.java" << 'EOF'
import java.util.*;
import java.util.function.*;

public class FeaturesTest {
    interface Greeter {
        String greet(String name);
    }

    static class Base {
        int v;
        Base(int v) { this.v = v; }
        int get() { return v; }
    }

    static class StaticNested {
        static int S = 100;
        int x;
        StaticNested(int x) { this.x = x; }
        int val() { return x + S; }
        static class Deep {
            static String tag() { return "DEEP"; }
        }
    }

    private int outerVal = 7;
    private int outerMethod(int k) { return outerVal * k; }

    class Inner {
        private int innerVal;
        Inner(int v) { this.innerVal = v; }
        int compute() {
            return innerVal + outerVal + outerMethod(2) + FeaturesTest.this.outerVal;
        }
    }

    static int addNums(int a, int b) { return a + b; }
    String addPrefix(String s) { return "PRE:" + s; }

    static Supplier<String> makeSupplier(String msg) {
        return () -> "SUP:" + msg;
    }

    public static void main(String[] args) {
        StaticNested sn = new StaticNested(23);
        FeaturesTest ft = new FeaturesTest();
        Inner in = ft.new Inner(5);
        String nestedRes = sn.val() + ":" + StaticNested.Deep.tag() + ":" + in.compute();

        int cap = 10;
        Greeter anonIface = new Greeter() {
            String suffix;
            { suffix = "!"; }
            public String greet(String n) {
                return "Hi " + n + suffix + cap;
            }
        };
        Base anonCls = new Base(30) {
            public int get() {
                return super.get() + cap;
            }
        };
        String anonRes = anonIface.greet("Bob") + ":" + anonCls.get();

        int[] box = {0};
        Runnable r = () -> { box[0] = 42; };
        r.run();

        Function<String, Integer> f1 = s -> s.length();
        IntBinaryOperator f2 = (int a, int b) -> a * b + cap;
        Greeter g1 = name -> "Yo " + name;
        String castRes = ((Greeter) n -> "Cast:" + n).greet("X");

        List<String> list = new ArrayList<>();
        list.add("bb");
        list.add("a");
        list.add("ccc");
        Collections.sort(list, (a, b) -> a.length() - b.length());

        String lambdaRes = box[0] + ":" + f1.apply("hello") + ":" + f2.applyAsInt(3, 4) + ":" +
                           g1.greet("Al") + ":" + castRes + ":" + makeSupplier("ok").get() + ":" + list.get(0);

        IntBinaryOperator mrStatic = FeaturesTest::addNums;
        Function<String, String> mrBound = ft::addPrefix;
        Function<String, Integer> mrUnbound = String::length;
        Function<String, StringBuilder> mrCtor = StringBuilder::new;
        IntFunction<int[]> mrArr = int[]::new;

        int[] arr = mrArr.apply(3);
        StringBuilder sb = mrCtor.apply("abc");
        sb.append("!");
        String mrefRes = mrStatic.applyAsInt(8, 9) + ":" + mrBound.apply("hi") + ":" +
                         mrUnbound.apply("world") + ":" + sb.toString() + ":" + arr.length;

        System.out.println(nestedRes + "|" + anonRes + "|" + lambdaRes + "|" + mrefRes);
    }
}
EOF
run_case "NestedAnonLambdaMethodRef" "FeaturesTest" "123:DEEP:33|Hi Bob!10:40|42:5:22:Yo Al:Cast:X:SUP:ok:a|17:PRE:hi:5:abc!:3" "$OUT/FeaturesTest.java"

# 8. Inherited static fields and lambdas passed to inherited setter methods
cat > "$OUT/InheritedMembers.java" << 'EOF'
interface IntListener {
    void onValue(int value);
}

class ParentBase {
    static int SHARED = 7;
    private IntListener listener;
    void setListener(IntListener l) { listener = l; }
    void fire(int value) { listener.onValue(value); }
}

class ChildDerived extends ParentBase {
}

public class InheritedMembers {
    public static void main(String[] args) {
        ChildDerived c = new ChildDerived();
        c.setListener(value -> System.out.println("value=" + (ChildDerived.SHARED + value)));
        c.fire(5);
    }
}
EOF
run_case "InheritedStaticFieldAndSetterLambda" "InheritedMembers" "value=12" "$OUT/InheritedMembers.java"

echo "Passed: $pass, Failed: $fail"
[ "$fail" -eq 0 ]
