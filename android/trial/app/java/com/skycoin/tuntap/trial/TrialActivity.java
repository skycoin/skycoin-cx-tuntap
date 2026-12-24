package com.skycoin.tuntap.trial;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;

/**
 * Asks Android's question (may this app make a VPN connection) and passes
 * the order of adb on to the service: "do" is start, stop or kill.
 */
public final class TrialActivity extends Activity {
    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        Intent question = VpnService.prepare(this);
        if (question == null) {
            pass();
        } else if (saved == null) {
            startActivityForResult(question, 1);
        }
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        if (result == RESULT_OK) {
            pass();
        } else {
            finish();
        }
    }

    private void pass() {
        String order = getIntent().getStringExtra("do");
        startForegroundService(new Intent(this, TrialService.class)
                .setAction(order == null ? "start" : order));
        finish();
    }
}
