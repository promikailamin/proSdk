package com.example.clocktapm3.test;

public class TapCounter {
    private int count;

    public void tap() {
        count = count + 1;
    }

    public void reset() {
        count = 0;
    }

    public int getCount() {
        return count;
    }

    public String getCountText() {
        return "Taps: " + count;
    }
}
