package com.skycoin.tuntap;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.RouteInfo;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.net.Inet6Address;
import java.net.InetAddress;

/**
 * Says which network the phone uses below the adapter, and each change of
 * it, as the program reads it (mobile/network.go).
 *
 * <p>It asks for the best network that is not a VPN. The callback of the
 * default network named the adapter itself on Android 17, although the app
 * is outside of the capture.
 */
final class Networks extends ConnectivityManager.NetworkCallback {
    interface Listener {
        /** An empty object is no network. */
        void onNetwork(JSONObject now);
    }

    private final ConnectivityManager manager;
    private final Listener listener;
    private Network current;

    Networks(Context context, Listener listener) {
        this.listener = listener;
        manager = context.getSystemService(ConnectivityManager.class);
        manager.requestNetwork(new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build(), this);
    }

    void close() {
        manager.unregisterNetworkCallback(this);
    }

    // Android calls these from one thread. After onAvailable, it always
    // calls onLinkPropertiesChanged with what the network is.

    @Override
    public void onAvailable(Network network) {
        current = network;
    }

    @Override
    public void onLinkPropertiesChanged(Network network, LinkProperties links) {
        if (!network.equals(current)) {
            return;
        }
        try {
            listener.onNetwork(say(links));
        } catch (JSONException e) {
            throw new AssertionError(e);
        }
    }

    @Override
    public void onLost(Network network) {
        if (network.equals(current)) {
            current = null;
            listener.onNetwork(new JSONObject());
        }
    }

    private static JSONObject say(LinkProperties links) throws JSONException {
        JSONArray addresses = new JSONArray();
        for (LinkAddress a : links.getLinkAddresses()) {
            addresses.put(text(a.getAddress()) + "/" + a.getPrefixLength());
        }
        JSONArray names = new JSONArray();
        for (InetAddress a : links.getDnsServers()) {
            names.put(text(a));
        }
        return new JSONObject().put("addresses", addresses).put("names", names)
                .put("way6", way6(links));
    }

    /**
     * Whether there is a way to the IPv6 internet: a route to everything, and
     * an address to be answered at. Mobile data may have such a route that
     * leads nowhere, and an address of the link alone with it.
     */
    private static boolean way6(LinkProperties links) {
        boolean route = false;
        for (RouteInfo r : links.getRoutes()) {
            route |= r.isDefaultRoute()
                    && r.getDestination().getAddress() instanceof Inet6Address;
        }
        boolean address = false;
        for (LinkAddress a : links.getLinkAddresses()) {
            // 2000::/3 is the IPv6 internet.
            address |= a.getAddress() instanceof Inet6Address
                    && (a.getAddress().getAddress()[0] & 0xe0) == 0x20;
        }
        return route && address;
    }

    /** The address without the card that one of a link names ("%wlan0"). */
    private static String text(InetAddress a) {
        String s = a.getHostAddress();
        int zone = s.indexOf('%');
        return zone < 0 ? s : s.substring(0, zone);
    }
}
