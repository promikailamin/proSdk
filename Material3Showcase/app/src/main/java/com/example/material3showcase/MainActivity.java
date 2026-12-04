package com.example.material3showcase;

import android.os.Bundle;
import android.view.View;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.floatingactionbutton.ExtendedFloatingActionButton;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.snackbar.Snackbar;

/**
 * Reference Material 3 screen built with the latest Material Components for Android.
 */
public class MainActivity extends AppCompatActivity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        MaterialButton filled = findViewById(R.id.button_filled);
        MaterialButton tonal = findViewById(R.id.button_tonal);
        MaterialButton outlined = findViewById(R.id.button_outlined);
        MaterialSwitch materialSwitch = findViewById(R.id.material_switch);
        ExtendedFloatingActionButton fab = findViewById(R.id.fab);

        View.OnClickListener showSnackbar = new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                Snackbar.make(view, R.string.snackbar_message, Snackbar.LENGTH_LONG)
                        .setAction(R.string.action_undo, new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                Toast.makeText(MainActivity.this,
                                        "Material 3 action restored", Toast.LENGTH_SHORT).show();
                            }
                        })
                        .show();
            }
        };

        filled.setOnClickListener(showSnackbar);
        tonal.setOnClickListener(showSnackbar);
        outlined.setOnClickListener(showSnackbar);

        fab.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                Snackbar.make(view, "Extended FAB pressed", Snackbar.LENGTH_SHORT).show();
            }
        });

        materialSwitch.setOnCheckedChangeListener((buttonView, isChecked) -> {
            String state = isChecked ? "on" : "off";
            Toast.makeText(this, "Material switch " + state, Toast.LENGTH_SHORT).show();
        });
    }
}
