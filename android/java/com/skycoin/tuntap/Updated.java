package com.skycoin.tuntap;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;

/**
 * Turns tuntap on again after an update of the app, when it was on until then.
 * Android ends the app for an update, and starts the service again only when
 * it is "Always-on VPN".
 */
public final class Updated extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        // The question of Android needs the user: without the right to be the
        // VPN, the app stays off.
        if (Intent.ACTION_MY_PACKAGE_REPLACED.equals(intent.getAction())
                && TuntapService.onUntilUpdate(context) && VpnService.prepare(context) == null) {
            context.startForegroundService(new Intent(context, TuntapService.class).setAction(TuntapService.ON));
        }
    }
}
