package com.skycoin.tuntap;

import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.database.ContentObserver;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.provider.Settings;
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
    /** Look at the settings of Android again. It turns nothing on. */
    static final String LOOK = "com.skycoin.tuntap.LOOK";

    private static final String TAG = "tuntap";
    private static final String CHANNEL = "on";
    private static final int NOTIFICATION = 1;
    /**
     * The process that tuntap is on in, and the start of the phone (its count)
     * that it is of: settings that outlive the app. No process when it is off.
     */
    private static final String ON_IN = "onIn";
    private static final String ON_BOOT = "onBoot";

    /**
     * Where Android keeps "Block connections without VPN". An app may not read
     * it, and is told when it changes. On a system that keeps it elsewhere, the
     * screen asks when it is opened (LOOK).
     */
    private static final String LOCKDOWN = "always_on_vpn_lockdown";

    /** How long an update may take from the end of the app until Android tells of it, in milliseconds. */
    private static final long UPDATE_TAKES = 60_000;

    private static volatile boolean on;

    private final ContentObserver lockdown = new ContentObserver(new Handler(Looper.getMainLooper())) {
        @Override
        public void onChange(boolean self) {
            synchronized (TuntapService.this) {
                if (program != null) {
                    tellBlocks();
                }
            }
        }
    };

    // Under the lock of this object.
    /** The latest start that Android told of. */
    private int start;
    private Program program;
    /** The settings that the adapter was given to the program for. */
    private JSONObject given;
    private String decides = "";
    private int text = R.string.starting;
    private Networks networks;
    private ParcelFileDescriptor adapter;
    private JSONObject network = new JSONObject();

    /** Whether tuntap is on, or starts. */
    static boolean isOn() {
        return on;
    }

    /**
     * Whether tuntap was on until Android ended the app for an update. It was
     * not when the phone was started since, or when the process that it was on
     * in ended before: tuntap is off then, and the screen says so.
     */
    static boolean onUntilUpdate(Context context) {
        SharedPreferences kept = context.getSharedPreferences(TAG, MODE_PRIVATE);
        int pid = kept.getInt(ON_IN, 0);
        if (pid == 0 || kept.getInt(ON_BOOT, 0) != boots(context)) {
            return false;
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return true; // Android 10 does not say how a process ended
        }
        // The latest is the first.
        for (ApplicationExitInfo end : context.getSystemService(ActivityManager.class)
                .getHistoricalProcessExitReasons(context.getPackageName(), pid, 0)) {
            if (context.getPackageName().equals(end.getProcessName())) {
                return endedByUpdate(end);
            }
        }
        return false;
    }

    /**
     * Android 14 and newer say that it was an update. Older ones say the same
     * of it as of a stop by the user: there it is one that was just now, for
     * Android tells of the update right after it.
     */
    private static boolean endedByUpdate(ApplicationExitInfo end) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            return end.getReason() == ApplicationExitInfo.REASON_PACKAGE_UPDATED;
        }
        return Math.abs(System.currentTimeMillis() - end.getTimestamp()) < UPDATE_TAKES;
    }

    private void keepOn(boolean now) {
        getSharedPreferences(TAG, MODE_PRIVATE).edit()
                .putInt(ON_IN, now ? Process.myPid() : 0)
                .putInt(ON_BOOT, boots(this))
                .apply();
    }

    /** How often the phone was started. */
    private static int boots(Context context) {
        return Settings.Global.getInt(context.getContentResolver(), Settings.Global.BOOT_COUNT, 0);
    }

    @Override
    public void onCreate() {
        super.onCreate();
        getSystemService(NotificationManager.class).createNotificationChannel(
                new NotificationChannel(CHANNEL, getString(R.string.channel),
                        NotificationManager.IMPORTANCE_LOW));
        getContentResolver().registerContentObserver(
                Settings.Secure.getUriFor(LOCKDOWN), false, lockdown);
    }

    /**
     * Android starts the service with the action of VpnService when it is
     * "Always-on VPN", and with no intent when it ended the app and starts
     * it again: both are "on".
     */
    @Override
    public synchronized int onStartCommand(Intent intent, int flags, int id) {
        start = id;
        String action = intent == null ? null : intent.getAction();
        if (OFF.equals(action) || (LOOK.equals(action) && program == null)) {
            turnOff();
            return START_NOT_STICKY;
        }
        if (program == null) {
            on = true;
            keepOn(true);
            notifyAs(R.string.starting);
            networks = new Networks(this, this);
            program = Program.take(this, this);
            // It may run already, for the screen.
            JSONObject settings = program.settings();
            if (settings != null) {
                onSettings(program, settings);
            }
        } else {
            notifyAs(text);
            tellBlocks();
        }
        return START_STICKY;
    }

    /**
     * Another VPN took the place of this one, or the user forgot it. Android
     * may call it from another thread than the rest.
     */
    @Override
    public void onRevoke() {
        turnOff();
    }

    @Override
    public void onDestroy() {
        getContentResolver().unregisterContentObserver(lockdown);
        end();
        super.onDestroy();
    }

    /**
     * Ends all of it in one step, for a start may come from another thread. A
     * start that is on its way already stands: Android then keeps the service.
     */
    private synchronized void turnOff() {
        end();
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf(start);
    }

    private synchronized void end() {
        if (networks != null) {
            networks.close();
            networks = null;
        }
        if (program != null) {
            // Not without a program: a service after this one may be on.
            on = false;
            keepOn(false);
            // The program stays when the screen has it too.
            program.send(Program.message("on", false), null);
            Program.leave(this);
            program = null;
            given = null;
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
        if (from != program || settings == given) {
            return;
        }
        given = settings;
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
            program.send(Program.message("network", network), null);
            tellBlocks();
            program.send(Program.message("on", true), adapter.getFileDescriptor());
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
    public synchronized void onDecides(Program from, String file) {
        if (from != program) {
            return;
        }
        decides = file;
        notifyAs(text);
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
        if (program != null) {
            program.send(Program.message("network", now), null);
        }
    }

    private synchronized void tellBlocks() {
        program.send(Program.message("blocks", isLockdownEnabled()), null);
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

    private void notifyAs(int now) {
        text = now;
        PendingIntent open = PendingIntent.getActivity(this, 0,
                new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        PendingIntent off = PendingIntent.getService(this, 0,
                new Intent(this, TuntapService.class).setAction(OFF), PendingIntent.FLAG_IMMUTABLE);
        Notification notification = new Notification.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.notification)
                .setColor(getColor(R.color.sign))
                .setContentTitle(getString(now))
                .setContentText(now != R.string.on ? null
                        : decides.isEmpty() ? getString(R.string.lists) : getString(R.string.decides, decides))
                .setContentIntent(open)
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
