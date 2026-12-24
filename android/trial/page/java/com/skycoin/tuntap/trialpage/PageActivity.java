package com.skycoin.tuntap.trialpage;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Bitmap;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.os.Bundle;
import android.os.SystemClock;
import android.util.Log;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

/** Opens the page of the intent, and writes to the log how it went. */
public final class PageActivity extends Activity {
    private static final String TAG = "tuntap-page";
    private WebView view;
    private long began;
    private String failed;
    private boolean started;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        view = new WebView(this);
        view.setFitsSystemWindows(true);
        view.getSettings().setCacheMode(WebSettings.LOAD_NO_CACHE);
        view.setWebViewClient(new WebViewClient() {
            @Override
            public void onPageStarted(WebView v, String url, Bitmap icon) {
                started = true;
            }

            @Override
            public void onReceivedError(WebView v, WebResourceRequest r, WebResourceError e) {
                if (r.isForMainFrame()) {
                    failed = e.getDescription().toString();
                }
            }

            @Override
            public void onPageCommitVisible(WebView v, String url) {
                // onPageFinished waits for every part, also for one from a
                // host that this network does not reach.
                Log.i(TAG, "shown \"" + v.getTitle() + "\" after "
                        + (SystemClock.elapsedRealtime() - began) + " ms, through a VPN: " + vpn());
            }

            @Override
            public void onPageFinished(WebView v, String url) {
                if (!started) {
                    // The page before, whose loading this one cut off.
                    return;
                }
                Log.i(TAG, (failed == null ? "opened \"" + v.getTitle() + "\"" : "failed " + failed)
                        + " after " + (SystemClock.elapsedRealtime() - began) + " ms, through a VPN: " + vpn());
            }
        });
        setContentView(view);
        load(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        load(intent);
    }

    private void load(Intent intent) {
        failed = null;
        started = false;
        view.stopLoading();
        began = SystemClock.elapsedRealtime();
        view.clearCache(true);
        view.loadUrl(intent.getStringExtra("url"));
    }

    private boolean vpn() {
        ConnectivityManager networks = getSystemService(ConnectivityManager.class);
        NetworkCapabilities c = networks.getNetworkCapabilities(networks.getActiveNetwork());
        return c != null && c.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
    }
}
