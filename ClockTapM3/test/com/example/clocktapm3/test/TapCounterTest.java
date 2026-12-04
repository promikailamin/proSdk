package com.example.clocktapm3.test;

public class TapCounterTest {
    public static void main(String[] args) {
        TapCounter c = new TapCounter();

        if (c.getCount() != 0) throw new AssertionError("initial count should be 0");
        if (!c.getCountText().equals("Taps: 0")) throw new AssertionError("initial text");

        c.tap();
        if (c.getCount() != 1) throw new AssertionError("count after one tap");
        if (!c.getCountText().equals("Taps: 1")) throw new AssertionError("text after one tap");

        c.tap();
        c.tap();
        if (c.getCount() != 3) throw new AssertionError("count after three taps");
        if (!c.getCountText().equals("Taps: 3")) throw new AssertionError("text after three taps");

        c.reset();
        if (c.getCount() != 0) throw new AssertionError("count after reset");
        if (!c.getCountText().equals("Taps: 0")) throw new AssertionError("text after reset");

        System.out.println("TapCounterTest: ALL PASS");
    }
}
