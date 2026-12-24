package com.skycoin.tuntap;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;

/**
 * Asks Android's question before the first start (may this app make a VPN
 * connection), and starts the service. It shows nothing yet.
 */
public final class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        if ("off".equals(getIntent().getStringExtra("do"))) {
            startService(new Intent(this, TuntapService.class).setAction(TuntapService.OFF));
            finish();
            return;
        }
        Intent question = VpnService.prepare(this);
        if (question == null) {
            turnOn();
        } else if (saved == null) {
            startActivityForResult(question, 1);
        }
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        if (result == RESULT_OK) {
            turnOn();
        } else {
            finish();
        }
    }

    private void turnOn() {
        startForegroundService(new Intent(this, TuntapService.class).setAction(TuntapService.ON));
        finish();
    }
}
