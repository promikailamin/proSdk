package com.example.clocktapm3;

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.Button;
import android.widget.TextView;

public class MainActivity extends Activity {
    private TextView clockText;
    private TextView countText;
    private Handler handler;
    private ClockTicker ticker;
    private int count;

    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        clockText = (TextView) findViewById(R.id.clock_text);
        countText = (TextView) findViewById(R.id.count_text);
        Button tapButton = (Button) findViewById(R.id.tap_button);
        Button resetButton = (Button) findViewById(R.id.reset_button);

        handler = new Handler(Looper.getMainLooper());
        ticker = new ClockTicker(clockText, handler);

        tapButton.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                onTap();
            }
        });
        resetButton.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                onReset();
            }
        });

        showCount();
    }

    protected void onResume() {
        super.onResume();
        handler.post(ticker);
    }

    protected void onPause() {
        super.onPause();
        handler.removeCallbacks(ticker);
    }

    public void onTap() {
        count = count + 1;
        showCount();
    }

    public void onReset() {
        count = 0;
        showCount();
    }

    private void showCount() {
        countText.setText("Taps: " + count);
    }
}
