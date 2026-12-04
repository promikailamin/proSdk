package com.example.clocktapm3.test;

public class ClockFormatterTest {
    public static void main(String[] args) {
        // 1 hour, 1 minute, 1 second = 3661 seconds = 3,661,000 ms
        String r = ClockFormatter.format(3661000L);
        if (!r.equals("01:01:01")) throw new AssertionError("expected 01:01:01 got " + r);

        r = ClockFormatter.format(59000L);
        if (!r.equals("00:00:59")) throw new AssertionError("expected 00:00:59 got " + r);

        r = ClockFormatter.format(3600000L);
        if (!r.equals("01:00:00")) throw new AssertionError("expected 01:00:00 got " + r);

        System.out.println("ClockFormatterTest: ALL PASS");
    }
}
