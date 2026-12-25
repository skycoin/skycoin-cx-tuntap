package com.skycoin.tuntap;

import android.content.Context;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.InetAddresses;
import android.os.Process;
import android.system.OsConstants;
import android.util.Log;

import org.json.JSONException;
import org.json.JSONObject;

import java.net.InetSocketAddress;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Says which app made a connection, for the list of them (mobile/apps.go).
 * Android tells it to the app that has the adapter, while the connection
 * lives. Nothing of it is written anywhere.
 */
final class Apps {
    /** The accounts of the apps of one user of the phone are below this. */
    private static final int USER = 100_000;

    private static final String GOOGLE = "com.google.android.gms";

    /** How many questions may wait, as many as in the program (maxWaiting). */
    private static final int MOST_WAITING = 256;

    private final ConnectivityManager connections;
    private final PackageManager packages;
    // One thread: the link is read on, and the names need no lock.
    private final ExecutorService asking = new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS,
            new LinkedBlockingQueue<>(MOST_WAITING), r -> new Thread(r, "apps"));
    private final Map<Integer, String> names = new HashMap<>();

    Apps(Context context) {
        connections = context.getSystemService(ConnectivityManager.class);
        packages = context.getPackageManager();
    }

    void close() {
        asking.shutdownNow();
    }

    /** Answers one question of the program. One that finds no place gets no answer. */
    void ask(JSONObject who, Consumer<JSONObject> answer) {
        try {
            asking.execute(() -> {
                try {
                    answer.accept(Program.message("id", who.getLong("id"), "name", name(owner(who))));
                } catch (JSONException | IllegalArgumentException e) {
                    Log.e("tuntap", "a question of the program", e);
                }
            });
        } catch (RejectedExecutionException e) {
            // Without a place, the connection stays without a name. A line for
            // each would fill the log.
            if (asking.isShutdown()) {
                Log.i("tuntap", "a question came as the program ended");
            }
        }
    }

    private int owner(JSONObject who) throws JSONException {
        try {
            return connections.getConnectionOwnerUid(
                    who.getString("protocol").equals("tcp") ? OsConstants.IPPROTO_TCP : OsConstants.IPPROTO_UDP,
                    new InetSocketAddress(InetAddresses.parseNumericAddress(who.getString("src")),
                            who.getInt("src_port")),
                    new InetSocketAddress(InetAddresses.parseNumericAddress(who.getString("dst")),
                            who.getInt("dst_port")));
        } catch (SecurityException e) {
            return Process.INVALID_UID; // tuntap was just turned off
        }
    }

    /** The name of the app as the user knows it, and "" when nobody says it. */
    private String name(int uid) {
        if (uid == Process.INVALID_UID) {
            return "";
        }
        if (uid % USER < Process.FIRST_APPLICATION_UID) {
            return "Android";
        }
        String name = names.get(uid);
        if (name == null) {
            name = label(uid);
            names.put(uid, name);
        }
        return name;
    }

    private String label(int uid) {
        String[] of = packages.getPackagesForUid(uid);
        if (of != null) {
            // Two of Google share an account, and this is the one with a name
            // that users know.
            if (Arrays.asList(of).contains(GOOGLE)) {
                of = new String[] {GOOGLE};
            }
            for (String one : of) {
                try {
                    return packages.getApplicationLabel(packages.getApplicationInfo(one, 0)).toString();
                } catch (PackageManager.NameNotFoundException e) {
                    Log.i("tuntap", "an app that is not seen: " + e.getMessage());
                }
            }
        }
        // Android shows us the apps that the user can open (the manifest).
        return "An app without a screen";
    }
}
