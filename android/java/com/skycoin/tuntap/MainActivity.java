package com.skycoin.tuntap;

import android.Manifest;
import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
import android.graphics.Insets;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.util.Log;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.webkit.JavascriptInterface;
import android.webkit.WebView;
import android.widget.FrameLayout;
import android.window.OnBackInvokedDispatcher;

import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/**
 * The screen: the page (Page), and what only an app can do for it. That is
 * Android's question before the first start (may this app make a VPN
 * connection), turning the service on and off, the settings of Android, and
 * the clipboard. All else that the page asks goes to the program.
 */
public final class MainActivity extends Activity implements Program.Owner {
    private static final String TAG = "tuntap";
    private static final int MAY_CONNECT = 1;
    private static final int MAY_NOTIFY = 2;
    private static final String OK = "{}";

    private FrameLayout frame;
    private WebView view;
    /**
     * The number of the page that is shown. The calls of each page are counted
     * from 1, so an answer to one that is gone must not reach the next.
     */
    private int shown;
    /** Who waits for the answer to Android's question. It is on the screen while there is one. */
    private final List<Consumer<String>> waiting = new ArrayList<>();

    // The page calls from a thread of its own.
    private volatile Program program;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        frame = new FrameLayout(this);
        frame.setBackgroundColor(getColor(R.color.page));
        frame.setOnApplyWindowInsetsListener(MainActivity::keepClear);
        setContentView(frame);
        barsAsThePage(getResources().getConfiguration());
        showPage();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                    OnBackInvokedDispatcher.PRIORITY_DEFAULT, this::back);
        }
    }

    private void showPage() {
        shown++;
        view = Page.make(this, new Bridge(shown), () -> {
            // Android ended the process of the page, as when memory is short.
            if (isDestroyed()) {
                return;
            }
            frame.removeAllViews();
            view.destroy();
            showPage();
        });
        frame.addView(view);
    }

    /** Keeps the page clear of the bars, of a hole in the screen, and of the keyboard. */
    private static WindowInsets keepClear(View frame, WindowInsets insets) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Insets bars = insets.getInsets(WindowInsets.Type.systemBars()
                    | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
            frame.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            return WindowInsets.CONSUMED;
        }
        return frame.onApplyWindowInsets(insets);
    }

    /** Dark signs on a light bar, and the other way round, as the page is. */
    private void barsAsThePage(Configuration now) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            boolean light = (now.uiMode & Configuration.UI_MODE_NIGHT_MASK) != Configuration.UI_MODE_NIGHT_YES;
            int both = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                    | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
            getWindow().getInsetsController().setSystemBarsAppearance(light ? both : 0, both);
        }
    }

    /** The page stays as it is when the phone is turned, or goes dark. */
    @Override
    public void onConfigurationChanged(Configuration now) {
        super.onConfigurationChanged(now);
        frame.setBackgroundColor(getColor(R.color.page));
        view.setBackgroundColor(getColor(R.color.page));
        barsAsThePage(now);
    }

    @Override
    protected void onStart() {
        super.onStart();
        program = Program.take(this, this);
        view.onResume();
        // The user may come from the settings of Android with the kill switch.
        pokeService();
    }

    /** A service that is on looks at the settings of Android again, and at its notification. */
    private void pokeService() {
        if (TuntapService.isOn()) {
            startService(new Intent(this, TuntapService.class).setAction(TuntapService.LOOK));
        }
    }

    @Override
    protected void onStop() {
        view.onPause();
        Program.leave(this);
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        frame.removeAllViews();
        view.destroy();
        super.onDestroy();
    }

    @SuppressWarnings("deprecation") // Android 12 and older have no other way
    @Override
    public void onBackPressed() {
        back();
    }

    /** The page closes what lies on top. With nothing there, the app goes to the background. */
    private void back() {
        view.evaluateJavascript("window.tuntapBack ? tuntapBack() : false", closed -> {
            if (!"true".equals(closed)) {
                moveTaskToBack(true);
            }
        });
    }

    // What the page asks.

    private final class Bridge {
        private final int page;

        Bridge(int page) {
            this.page = page;
        }

        @JavascriptInterface
        public void call(int id, String name, String args) {
            Consumer<String> to = body -> answer(page, id, body);
            JSONObject given;
            try {
                given = new JSONObject(args);
            } catch (JSONException e) {
                to.accept(Program.error("The page asked for what is not understood."));
                return;
            }
            switch (name) {
                case "turnOn" -> runOnUiThread(() -> turnOn(to));
                case "turnOff" -> runOnUiThread(() -> turnOff(to));
                case "vpnSettings" -> runOnUiThread(() -> vpnSettings(to));
                case "copy" -> runOnUiThread(() -> copy(to, given.optString("text")));
                default -> program.call(name, given, to);
            }
        }
    }

    private void answer(int page, int id, String body) {
        runOnUiThread(() -> {
            if (!isDestroyed() && page == shown) {
                view.evaluateJavascript("tuntapAnswer(" + id + "," + JSONObject.quote(body) + ")", null);
            }
        });
    }

    private void turnOn(Consumer<String> to) {
        Intent question = VpnService.prepare(this);
        if (question == null) {
            turnOnNow(List.of(to));
            return;
        }
        waiting.add(to);
        if (waiting.size() > 1) {
            return; // The question is on the screen already.
        }
        try {
            startActivityForResult(question, MAY_CONNECT);
        } catch (ActivityNotFoundException e) {
            tell(takeWaiting(), Program.error("This phone lets no app make a VPN connection."));
        }
    }

    private List<Consumer<String>> takeWaiting() {
        List<Consumer<String>> all = new ArrayList<>(waiting);
        waiting.clear();
        return all;
    }

    private static void tell(List<Consumer<String>> all, String body) {
        for (Consumer<String> to : all) {
            to.accept(body);
        }
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        if (request != MAY_CONNECT || waiting.isEmpty()) {
            return;
        }
        List<Consumer<String>> all = takeWaiting();
        if (result == RESULT_OK) {
            turnOnNow(all);
        } else {
            tell(all, Program.error("Android did not allow it. CX TUNTAP needs its yes to capture "
                    + "the traffic. If another app is the \"Always-on VPN\", turn that off first."));
        }
    }

    private void turnOnNow(List<Consumer<String>> all) {
        startForegroundService(new Intent(this, TuntapService.class).setAction(TuntapService.ON));
        tell(all, OK);
        // The notification is shown only with the yes of the user. tuntap
        // works without it, so nothing waits for the answer.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS}, MAY_NOTIFY);
        }
    }

    @Override
    public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        // What was posted before the yes is gone: the service posts it again.
        pokeService();
    }

    private void turnOff(Consumer<String> to) {
        startService(new Intent(this, TuntapService.class).setAction(TuntapService.OFF));
        to.accept(OK);
    }

    private void vpnSettings(Consumer<String> to) {
        try {
            startActivity(new Intent(Settings.ACTION_VPN_SETTINGS));
            to.accept(OK);
        } catch (ActivityNotFoundException e) {
            to.accept(Program.error("Open the settings of Android, and look for VPN there."));
        }
    }

    private void copy(Consumer<String> to, String text) {
        try {
            getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText(TAG, text));
            to.accept(OK);
        } catch (RuntimeException e) { // a text that is too large for Android
            Log.w(TAG, "copying", e);
            to.accept(Program.error("It could not be copied."));
        }
    }
}
