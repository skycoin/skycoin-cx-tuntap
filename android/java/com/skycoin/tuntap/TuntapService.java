package com.skycoin.tuntap;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;

/**
 * Holds the adapter while tuntap is on, and keeps the program running that
 * the traffic ends in.
 *
 * <p>The adapter stays open here when the program dies: what the phone sends
 * goes nowhere until the program runs again, and not around tuntap.
 */
public final class TuntapService extends VpnService implements Program.Owner, Networks.Listener {
    static final String ON = "com.skycoin.tuntap.ON";
    static final String OFF = "com.skycoin.tuntap.OFF";

    private static final String TAG = "tuntap";
    private static final String CHANNEL = "on";
    private static final int NOTIFICATION = 1;

    // Under the lock of this object.
    private Program program;
    private Networks networks;
    private ParcelFileDescriptor adapter;
    private JSONObject network = new JSONObject();

    @Override
    public void onCreate() {
        super.onCreate();
        getSystemService(NotificationManager.class).createNotificationChannel(
                new NotificationChannel(CHANNEL, getString(R.string.channel),
                        NotificationManager.IMPORTANCE_LOW));
    }

    /**
     * Android starts the service with the action of VpnService when it is
     * "Always-on VPN", and with no intent when it ended the app and starts
     * it again: both are "on".
     */
    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        if (intent != null && OFF.equals(intent.getAction())) {
            turnOff();
            return START_NOT_STICKY;
        }
        synchronized (this) {
            if (program == null) {
                notifyAs(R.string.starting);
                networks = new Networks(this, this);
                program = new Program(this, this);
                program.start();
            } else {
                notifyAs(adapter == null ? R.string.starting : R.string.on);
                tellBlocks();
            }
        }
        return START_STICKY;
    }

    /** Another VPN took the place of this one, or the user forgot it. */
    @Override
    public void onRevoke() {
        turnOff();
    }

    @Override
    public void onDestroy() {
        end();
        super.onDestroy();
    }

    private void turnOff() {
        end();
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    private synchronized void end() {
        if (networks != null) {
            networks.close();
            networks = null;
        }
        if (program != null) {
            // The program ends when its link does.
            program.close();
            program = null;
        }
        if (adapter != null) {
            try {
                adapter.close();
            } catch (IOException e) {
                Log.w(TAG, "closing the adapter", e);
            }
            adapter = null;
        }
    }

    // What the program says. from is the program that said it: one that was
    // ended says nothing any more.

    @Override
    public synchronized void onSettings(Program from, JSONObject settings) {
        if (from != program) {
            return;
        }
        try {
            if (adapter == null) {
                adapter = make(settings);
            }
            if (adapter == null) {
                // The user took the right back, or another app has it for good.
                Log.w(TAG, "Android gives no adapter");
                turnOff();
                return;
            }
            program.send(new JSONObject().put("network", network), null);
            tellBlocks();
            program.send(new JSONObject().put("on", true), adapter.getFileDescriptor());
        } catch (JSONException | PackageManager.NameNotFoundException
                | IllegalArgumentException | IllegalStateException | SecurityException e) {
            Log.e(TAG, "making the adapter", e);
            notifyAs(R.string.trouble);
        }
    }

    @Override
    public synchronized void onUp(Program from, boolean up, String error) {
        if (from != program) {
            return;
        }
        if (!error.isEmpty()) {
            Log.w(TAG, "the program: " + error);
        }
        notifyAs(up ? R.string.on : R.string.trouble);
    }

    @Override
    public synchronized void onEnded(Program from) {
        if (from == program) {
            notifyAs(R.string.trouble);
        }
    }

    // What Android says of the network.

    @Override
    public synchronized void onNetwork(JSONObject now) {
        network = now;
        if (program == null) {
            return;
        }
        try {
            program.send(new JSONObject().put("network", now), null);
        } catch (JSONException e) {
            throw new AssertionError(e);
        }
    }

    private synchronized void tellBlocks() {
        try {
            program.send(new JSONObject().put("blocks", isLockdownEnabled()), null);
        } catch (JSONException e) {
            throw new AssertionError(e);
        }
    }

    private ParcelFileDescriptor make(JSONObject settings)
            throws JSONException, PackageManager.NameNotFoundException {
        Builder builder = new Builder()
                .setSession(getString(R.string.app))
                .setMtu(settings.getInt("mtu"))
                // The sockets of the program have the account of the app, and
                // must not come back into the adapter.
                .addDisallowedApplication(getPackageName())
                // A VPN counts as a network that costs by the amount, whatever
                // is below it, unless it says otherwise.
                .setMetered(false);
        for (String a : strings(settings.getJSONArray("addresses"))) {
            builder.addAddress(address(a), length(a));
        }
        for (String r : strings(settings.getJSONArray("routes"))) {
            builder.addRoute(address(r), length(r));
        }
        for (String n : strings(settings.getJSONArray("names"))) {
            builder.addDnsServer(n);
        }
        return builder.establish();
    }

    private static String[] strings(JSONArray a) throws JSONException {
        String[] s = new String[a.length()];
        for (int i = 0; i < s.length; i++) {
            s[i] = a.getString(i);
        }
        return s;
    }

    private static String address(String prefix) {
        return prefix.substring(0, prefix.indexOf('/'));
    }

    private static int length(String prefix) {
        return Integer.parseInt(prefix.substring(prefix.indexOf('/') + 1));
    }

    private void notifyAs(int text) {
        PendingIntent off = PendingIntent.getService(this, 0,
                new Intent(this, TuntapService.class).setAction(OFF), PendingIntent.FLAG_IMMUTABLE);
        Notification notification = new Notification.Builder(this, CHANNEL)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentTitle(getString(text))
                .setOngoing(true)
                .addAction(new Notification.Action.Builder(null, getString(R.string.turn_off), off).build())
                .build();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED);
        } else {
            startForeground(NOTIFICATION, notification);
        }
    }
}
