package com.example.clocktapm3;

import android.view.View;

public class ButtonListener implements View.OnClickListener {
    private MainActivity activity;
    private int action;

    public ButtonListener(MainActivity activity, int action) {
        this.activity = activity;
        this.action = action;
    }

    public void onClick(View v) {
        if (action == 1) {
            activity.onTap();
        } else {
            activity.onReset();
        }
    }
}
