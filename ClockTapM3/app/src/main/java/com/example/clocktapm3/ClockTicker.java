package com.example.clocktapm3;

import android.os.Handler;
import android.widget.TextView;
import java.text.SimpleDateFormat;
import java.util.Date;

public class ClockTicker implements Runnable {
    private TextView target;
    private Handler handler;
    private SimpleDateFormat format;

    public ClockTicker(TextView target, Handler handler) {
        this.target = target;
        this.handler = handler;
        this.format = new SimpleDateFormat("HH:mm:ss");
    }

    public void run() {
        target.setText(format.format(new Date()));
        handler.postDelayed(this, 1000L);
    }
}
