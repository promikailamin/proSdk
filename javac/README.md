# javac

A fast, standalone Java-to-JVM bytecode compiler written in C99 (`javac` CLI-compatible) with Java 8–25 language features.

## Building

### Native build (size-optimized, stripped)
```sh
make
```

### Native build (maximum speed `-O3`)
```sh
make fast
```

### ARM64 (`aarch64`) build
On an ARM64 Linux/macOS host:
```sh
make arm64
```
Or cross-compiling from x86_64 Linux (requires `aarch64-linux-gnu-gcc`):
```sh
make arm64 ARM64_CC=aarch64-linux-gnu-gcc
```

## Supported Features
- **CLI**: `-d`, `-cp`/`-classpath`/`--class-path`, `-sourcepath`, `-source`, `-target`, `--release`, `-g`/`-g:none`, `-nowarn`, `-verbose`, `-Werror`, `-version`, `-help`, `@argfile`, incremental `.class` classpath resolution.
- **Core Java**: Classes, interfaces, inheritance, constructors, fields, methods, overloading, primitives, arrays, strings + `StringBuilder`, `if`/`else`, `while`, `do-while`, `for`, `switch`, `try`/`catch`/`finally`, `throw`, `assert`, `synchronized`.
- **Modern Java (8–25)**:
  - `var` local variable type inference (Java 10)
  - Text blocks `"""..."""` with incidental indentation stripping (Java 15)
  - `record` declarations with fields, canonical/compact constructors, accessors, and `toString()` (Java 16)
  - `enum` declarations (`name()`, `ordinal()`, `toString()`)
  - Switch expressions with `->`, multi-label `case a, b ->`, `String` switch, and `yield` (Java 14/21)
  - Pattern matching for `instanceof` (`if (obj instanceof String s)`) (Java 16)
  - Enhanced `for-each` over both arrays and `Iterable`/`List`/`Set`, plus autoboxing/unboxing
  - `try-with-resources` & multi-catch `catch (A | B e)`
  - Unnamed variables `_` (Java 22)
  - Compact source files, instance `void main()`, and `IO.println` (Java 25 JEP 512)

## Limitations
Advanced JLS features such as full generic wildcard capture inference, lambda/`invokedynamic` metafactory generation, annotation processors, and JPMS modules are not implemented.
