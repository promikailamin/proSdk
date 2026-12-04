package com.example.clocktapm3;

import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.TextView;
import androidx.appcompat.app.AppCompatActivity;
import com.google.android.material.button.MaterialButton;

public class MainActivity extends AppCompatActivity {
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
        MaterialButton tapButton = (MaterialButton) findViewById(R.id.tap_button);
        MaterialButton resetButton = (MaterialButton) findViewById(R.id.reset_button);

        handler = new Handler(Looper.getMainLooper());
        ticker = new ClockTicker(clockText, handler);

        tapButton.setOnClickListener(new ButtonListener(this, 1));
        resetButton.setOnClickListener(new ButtonListener(this, 0));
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
