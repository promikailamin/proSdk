package com.example.std;

import android.app.Activity;
import android.os.Bundle;
import com.acme.ui.Banner;
import com.example.greeter.Greeter;

public class MainActivity extends Activity {
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String v = BuildConfig.VERSION_NAME;
        int id = Greeter.greetingId();
        String t = Banner.text();
    }
}
