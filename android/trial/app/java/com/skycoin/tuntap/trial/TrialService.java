package com.skycoin.tuntap.trial;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.RouteInfo;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/**
 * Makes the adapter, starts the program (libtuntap.so) and hands the
 * adapter to it. The adapter stays open here: while the program is gone,
 * what the phone sends stays in the adapter, and the program is started
 * again.
 */
public final class TrialService extends VpnService {
    private static final String TAG = "tuntap-trial";
    private static final String ADDRESS = "10.111.222.1";
    private static final String ADDRESS6 = "fd74:756e:7461:70::1";
    private static final String NAMES = "10.111.222.53";
    private static final int MTU = 1500;

    private ConnectivityManager networks;
    private ConnectivityManager.NetworkCallback watcher;

    // Under the lock of this object.
    private ParcelFileDescriptor adapter;
    private Process program;
    private LocalSocket socket;
    private Network current;
    private LinkProperties links;
    private NetworkCapabilities abilities;

    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        // "Always-on VPN" starts the service with the action of VpnService,
        // and a restart by Android with no intent.
        String order = intent == null ? "again" : intent.getAction();
        say("order " + order + ", always-on " + isAlwaysOn() + ", lockdown " + isLockdownEnabled());
        foreground();
        if ("stop".equals(order)) {
            stopAll();
            stopSelf();
            return START_NOT_STICKY;
        }
        if ("kill".equals(order)) {
            synchronized (this) {
                if (program != null) {
                    program.destroyForcibly();
                }
            }
            return START_STICKY;
        }
        start();
        return START_STICKY;
    }

    @Override
    public void onRevoke() {
        say("revoked");
        stopAll();
        stopSelf();
    }

    @Override
    public void onDestroy() {
        say("destroyed");
        stopAll();
        super.onDestroy();
    }

    private void foreground() {
        NotificationManager manager = getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel(
                "trial", "tuntap trial", NotificationManager.IMPORTANCE_LOW));
        Notification notification = new Notification.Builder(this, "trial")
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentTitle("tuntap trial captures the traffic")
                .setOngoing(true)
                .build();
        if (android.os.Build.VERSION.SDK_INT >= 34) {
            startForeground(1, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED);
        } else {
            startForeground(1, notification);
        }
    }

    private synchronized void start() {
        if (adapter != null) {
            return;
        }
        try {
            adapter = new Builder()
                    .setSession("tuntap trial")
                    .setMtu(MTU)
                    .addAddress(ADDRESS, 32)
                    .addAddress(ADDRESS6, 128)
                    .addRoute("0.0.0.0", 0)
                    .addRoute("::", 0)
                    .addDnsServer(NAMES)
                    // The sockets of the program have the account of the
                    // app, and must not come back into the adapter.
                    .addDisallowedApplication(getPackageName())
                    // On Android 10 and later a VPN counts as metered by
                    // itself; this makes it what the network below is.
                    .setMetered(false)
                    .establish();
        } catch (Exception e) {
            say("no adapter: " + e);
        }
        if (adapter == null) {
            say("no adapter: the user did not agree, or another VPN is always on");
            stopSelf();
            return;
        }
        say("adapter made");
        watch();
        new Thread(this::keep, "program").start();
    }

    private synchronized void stopAll() {
        if (watcher != null) {
            networks.unregisterNetworkCallback(watcher);
            watcher = null;
        }
        if (adapter != null) {
            close(adapter);
            adapter = null;
        }
        close(socket);
        socket = null;
        if (program != null) {
            program.destroy();
            program = null;
        }
        stopForeground(STOP_FOREGROUND_REMOVE);
    }

    private synchronized boolean on() {
        return adapter != null;
    }

    /** Starts the program, and again each time that it ends. */
    private void keep() {
        while (on()) {
            try {
                runOnce();
            } catch (IOException | JSONException e) {
                say("program: " + e);
            } catch (InterruptedException e) {
                return;
            }
            try {
                Thread.sleep(1000);
            } catch (InterruptedException e) {
                return;
            }
        }
    }

    private void runOnce() throws IOException, JSONException, InterruptedException {
        String path = new File(getFilesDir(), "tuntap.sock").getPath();
        Process p;
        synchronized (this) {
            if (adapter == null) {
                return;
            }
            p = new ProcessBuilder(
                    new File(getApplicationInfo().nativeLibraryDir, "libtuntap.so").getPath(), path)
                    .redirectErrorStream(true)
                    .start();
            program = p;
        }
        say("program started");
        try (BufferedReader out = new BufferedReader(
                new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
            for (String line; (line = out.readLine()) != null; ) {
                say("| " + line);
                if (line.equals("ready")) {
                    handOver(path);
                }
            }
        } finally {
            // Whatever ended the reading, no program is left behind: the
            // next one is started after this one is gone.
            p.destroy();
            say("program ended with " + p.waitFor());
            synchronized (this) {
                close(socket);
                socket = null;
            }
        }
    }

    /** Gives the program the adapter, and the network of now. */
    private synchronized void handOver(String path) throws IOException, JSONException {
        if (adapter == null) {
            return;
        }
        JSONObject first = new JSONObject().put("adapter", new JSONObject()
                .put("mtu", MTU)
                .put("addresses", new JSONArray().put(ADDRESS).put(ADDRESS6))
                .put("names", NAMES));
        socket = new LocalSocket();
        socket.connect(new LocalSocketAddress(path, LocalSocketAddress.Namespace.FILESYSTEM));
        socket.setFileDescriptorsForSend(new FileDescriptor[] {adapter.getFileDescriptor()});
        write(first);
        socket.setFileDescriptorsForSend(null);
        tell();
    }

    private void write(JSONObject message) throws IOException {
        socket.getOutputStream().write((message + "\n").getBytes(StandardCharsets.UTF_8));
    }

    /** Says the network of now to the program. The caller has the lock. */
    private void tell() {
        if (socket == null) {
            return;
        }
        try {
            JSONObject network = new JSONObject();
            if (current != null && links != null && abilities != null) {
                JSONArray addresses = new JSONArray();
                for (LinkAddress a : links.getLinkAddresses()) {
                    addresses.put(text(a.getAddress()) + "/" + a.getPrefixLength());
                }
                JSONArray names = new JSONArray();
                for (InetAddress a : links.getDnsServers()) {
                    names.put(text(a));
                }
                boolean way6 = false;
                for (RouteInfo r : links.getRoutes()) {
                    way6 |= r.isDefaultRoute() && r.hasGateway()
                            && r.getGateway() instanceof java.net.Inet6Address;
                }
                network.put("kind", kind()).put("addresses", addresses)
                        .put("names", names).put("way6", way6);
            }
            write(new JSONObject().put("network", network));
        } catch (IOException | JSONException e) {
            say("the network was not told: " + e);
        }
    }

    /** An address without the zone ("%wlan0") of a link-local one. */
    private static String text(InetAddress a) {
        String s = a.getHostAddress();
        int zone = s.indexOf('%');
        return zone < 0 ? s : s.substring(0, zone);
    }

    private String kind() {
        String kind = "other";
        if (abilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
            kind = "wifi";
        } else if (abilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
            kind = "mobile";
        }
        // The network must be the one below the adapter: this would show
        // that it is not.
        return abilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ? kind + "+vpn" : kind;
    }

    private void watch() {
        networks = getSystemService(ConnectivityManager.class);
        watcher = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network n) {
                synchronized (TrialService.this) {
                    current = n;
                    links = null;
                    abilities = null;
                }
            }

            @Override
            public void onCapabilitiesChanged(Network n, NetworkCapabilities c) {
                synchronized (TrialService.this) {
                    // It comes with every change of the strength of the
                    // signal: only the first one of a network is told.
                    boolean first = abilities == null;
                    abilities = c;
                    if (first && links != null) {
                        tell();
                    }
                }
            }

            @Override
            public void onLinkPropertiesChanged(Network n, LinkProperties l) {
                synchronized (TrialService.this) {
                    links = l;
                    if (abilities != null) {
                        tell();
                    }
                }
            }

            @Override
            public void onLost(Network n) {
                synchronized (TrialService.this) {
                    current = null;
                    tell();
                }
            }
        };
        // The best network that is not a VPN. The callback of the default
        // network named the adapter itself on Android 17, though the app is
        // outside of the capture: the program then took its own address for
        // the server of names, and no name was found.
        networks.requestNetwork(new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build(), watcher);
    }

    private static void close(java.io.Closeable c) {
        if (c == null) {
            return;
        }
        try {
            c.close();
        } catch (IOException e) {
            say2("close: " + e);
        }
    }

    private static void say2(String line) {
        Log.i(TAG, line);
    }

    /** Writes a line to the log of Android and to files/trial.log. */
    private void say(String line) {
        say2(line);
        String time = new SimpleDateFormat("HH:mm:ss.SSS", Locale.ROOT).format(new Date());
        synchronized (TAG) {
            try (FileWriter w = new FileWriter(new File(getFilesDir(), "trial.log"), true)) {
                w.write(time + " " + line + "\n");
            } catch (IOException e) {
                say2("log: " + e);
            }
        }
    }
}
