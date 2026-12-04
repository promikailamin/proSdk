package com.example.clocktapm3.test;

public class ClockFormatter {
    public static String format(long nowMillis) {
        long totalSec = nowMillis / 1000;
        int sec = (int) (totalSec % 60);
        int min = (int) ((totalSec / 60) % 60);
        int hour = (int) ((totalSec / 3600) % 24);
        return pad(hour) + ":" + pad(min) + ":" + pad(sec);
    }

    private static String pad(int v) {
        return v < 10 ? "0" + v : String.valueOf(v);
    }
}
