package com.skycoin.tuntap;

import android.annotation.SuppressLint;
import android.content.Context;
import android.net.Uri;
import android.util.Log;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Map;

/**
 * The web view with the page of tuntap: the one of the desktop window, with
 * what a phone needs on top (android/page). It has the files of the app and
 * nothing else. Its network is off, and no other address opens in it.
 */
final class Page extends WebViewClient {
    /** An origin that is nowhere: names under "invalid" lead to no machine (RFC 2606). */
    private static final String HOST = "tuntap.invalid";
    static final String START = "https://" + HOST + "/index.html";

    private static final Map<String, String> FILES = Map.of(
            "/index.html", "text/html",
            "/app.css", "text/css",
            "/android.css", "text/css",
            "/app.js", "text/javascript",
            "/android.js", "text/javascript",
            "/main.js", "text/javascript");

    /** As that of the desktop (internal/desktop/assets.go), and with no address to ask. */
    private static final Map<String, String> HEADERS = Map.of(
            "Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; "
                    + "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            "X-Content-Type-Options", "nosniff",
            "Cache-Control", "no-store",
            "Referrer-Policy", "no-referrer");

    private final Context context;
    private final Runnable gone;

    private Page(Context context, Runnable gone) {
        this.context = context;
        this.gone = gone;
    }

    /** Makes the view. bridge is what the page calls; gone is called when its process died. */
    @SuppressLint({"SetJavaScriptEnabled", "JavascriptInterface"})
    static WebView make(Context context, Object bridge, Runnable gone) {
        WebView view = new WebView(context);
        WebSettings settings = view.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setBlockNetworkLoads(true);
        settings.setGeolocationEnabled(false);
        settings.setSupportMultipleWindows(false);
        settings.setSupportZoom(false);
        view.setWebViewClient(new Page(context, gone));
        view.addJavascriptInterface(bridge, "tuntapAndroid");
        view.setBackgroundColor(context.getColor(R.color.page));
        view.loadUrl(START);
        return view;
    }

    @Override
    public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
        Uri url = request.getUrl();
        String kind = HOST.equals(url.getHost()) && "https".equals(url.getScheme())
                ? FILES.get(url.getPath()) : null;
        if (kind != null) {
            try {
                return new WebResourceResponse(kind, "utf-8", 200, "OK", HEADERS,
                        context.getAssets().open("page" + url.getPath()));
            } catch (IOException e) {
                Log.e("tuntap", "a file of the page", e);
            }
        }
        return new WebResourceResponse("text/plain", "utf-8", 404, "Not Found", HEADERS,
                new ByteArrayInputStream(new byte[0]));
    }

    /** The page goes nowhere else. */
    @Override
    public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
        return true;
    }

    @Override
    public boolean onRenderProcessGone(WebView view, RenderProcessGoneDetail detail) {
        gone.run();
        return true;
    }
}
