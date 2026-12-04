package com.example.clocktapm3;

import android.os.Handler;
import android.widget.TextView;

public class ClockTicker implements Runnable {
    private final TextView text;
    private final Handler handler;

    public ClockTicker(TextView text, Handler handler) {
        this.text = text;
        this.handler = handler;
    }

    public void run() {
        long now = System.currentTimeMillis();
        long totalSec = now / 1000;
        int sec = (int) (totalSec % 60);
        int min = (int) ((totalSec / 60) % 60);
        int hour = (int) ((totalSec / 3600) % 24);
        String hh = hour < 10 ? "0" + hour : String.valueOf(hour);
        String mm = min < 10 ? "0" + min : String.valueOf(min);
        String ss = sec < 10 ? "0" + sec : String.valueOf(sec);
        text.setText(hh + ":" + mm + ":" + ss);
        handler.postDelayed(this, 1000);
    }
}
