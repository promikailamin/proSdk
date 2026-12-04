package com.example.prosdk.material3;

import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import android.app.Activity;

/**
 * Material 3 styled screen built with proSdk only.
 *
 * All Material 3 surfaces (colour roles, 24dp cards, pill buttons, tonal
 * chips and the FAB) are created with platform views and code-defined
 * GradientDrawable shapes so the app needs no external AAR resources.
 */
public class MainActivity extends Activity {

    // android.R.style.Theme_Material_Light_NoActionBar
    private static final int THEME_MATERIAL_LIGHT_NO_ACTION_BAR = 16974401;

    private float density;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        setTheme(THEME_MATERIAL_LIGHT_NO_ACTION_BAR);
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        density = getResources().getDisplayMetrics().density;
        getWindow().setStatusBarColor(Color.parseColor("#6750A4"));
        getWindow().setNavigationBarColor(Color.parseColor("#FFFBFE"));

        LinearLayout hero = (LinearLayout) findViewById(R.id.hero);
        LinearLayout card = (LinearLayout) findViewById(R.id.card);
        TextView chipOne = (TextView) findViewById(R.id.chip_one);
        TextView chipTwo = (TextView) findViewById(R.id.chip_two);
        TextView chipThree = (TextView) findViewById(R.id.chip_three);
        Button filled = (Button) findViewById(R.id.button_filled);
        Button tonal = (Button) findViewById(R.id.button_tonal);
        Button outlined = (Button) findViewById(R.id.button_outlined);
        final Switch materialSwitch = (Switch) findViewById(R.id.material_switch);
        ProgressBar progress = (ProgressBar) findViewById(R.id.progress);
        TextView fab = (TextView) findViewById(R.id.fab);

        hero.setBackground(rounded(Color.parseColor("#6750A4"), 28, 0, Color.TRANSPARENT));
        card.setBackground(rounded(Color.parseColor("#F3EDF7"), 24, 1, Color.parseColor("#CAC4D0")));
        card.setElevation(dp(2));

        chipOne.setBackground(rounded(Color.parseColor("#E8DEF8"), 50, 0, Color.TRANSPARENT));
        chipTwo.setBackground(rounded(Color.parseColor("#E8DEF8"), 50, 0, Color.TRANSPARENT));
        chipThree.setBackground(rounded(Color.parseColor("#FFD8E4"), 50, 0, Color.TRANSPARENT));

        filled.setBackground(rounded(Color.parseColor("#6750A4"), 20, 0, Color.TRANSPARENT));
        filled.setTextColor(Color.WHITE);
        filled.setAllCaps(false);

        tonal.setBackground(rounded(Color.parseColor("#E8DEF8"), 20, 0, Color.TRANSPARENT));
        tonal.setTextColor(Color.parseColor("#1D192B"));
        tonal.setAllCaps(false);

        outlined.setBackground(rounded(Color.TRANSPARENT, 20, 1, Color.parseColor("#79747E")));
        outlined.setTextColor(Color.parseColor("#6750A4"));
        outlined.setAllCaps(false);

        fab.setBackground(rounded(Color.parseColor("#EADDFF"), 28, 0, Color.TRANSPARENT));
        fab.setElevation(dp(6));
        LinearLayout.LayoutParams fabParams = (LinearLayout.LayoutParams) fab.getLayoutParams();
        fabParams.gravity = Gravity.END;
        fab.setLayoutParams(fabParams);

        progress.setIndeterminate(false);
        progress.setMax(100);
        progress.setProgress(70);
        progress.setProgressTintList(android.content.res.ColorStateList.valueOf(
                Color.parseColor("#6750A4")));

        filled.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                Toast.makeText(MainActivity.this, R.string.toast_filled, Toast.LENGTH_SHORT).show();
            }
        });

        tonal.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                Toast.makeText(MainActivity.this, R.string.toast_tonal, Toast.LENGTH_SHORT).show();
            }
        });

        outlined.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                Toast.makeText(MainActivity.this, R.string.toast_outlined, Toast.LENGTH_SHORT).show();
            }
        });

        fab.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                Toast.makeText(MainActivity.this, R.string.toast_fab, Toast.LENGTH_SHORT).show();
            }
        });

        materialSwitch.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                String text = materialSwitch.isChecked()
                        ? getString(R.string.toast_switch_on)
                        : getString(R.string.toast_switch_off);
                Toast.makeText(MainActivity.this, text, Toast.LENGTH_SHORT).show();
            }
        });
    }

    private int dp(int value) {
        return (int) (value * density + 0.5f);
    }

    private GradientDrawable rounded(int fill, int radiusDp, int strokeDp, int strokeColor) {
        GradientDrawable shape = new GradientDrawable();
        shape.setShape(GradientDrawable.RECTANGLE);
        shape.setColor(fill);
        shape.setCornerRadius(dp(radiusDp));
        if (strokeDp > 0) {
            shape.setStroke(dp(strokeDp), strokeColor);
        }
        return shape;
    }
}
