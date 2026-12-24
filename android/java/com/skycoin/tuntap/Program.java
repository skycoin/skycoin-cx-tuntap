package com.skycoin.tuntap;

import android.content.Context;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.util.Log;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

/**
 * The Go program (libtuntap.so) and the link to it (mobile/link.go). The
 * program is started again each time that it ends, until close.
 */
final class Program {
    /** Who has the program. It is called from the threads of the program. */
    interface Owner {
        /** The program runs, and says what the adapter is to be made with. */
        void onSettings(Program from, JSONObject settings);

        void onUp(Program from, boolean up, String error);

        void onEnded(Program from);
    }

    private static final String TAG = "tuntap";
    private static final long FIRST_WAIT = 1000;
    private static final long LONGEST_WAIT = 30_000;
    /** A program that ran this long did not fail at its start. */
    private static final long RAN_WELL = 60_000;

    private final Owner owner;
    private final File file;
    private final File folder;

    // Under the lock of this object.
    private boolean closed;
    private LocalSocket link;

    Program(Context context, Owner owner) {
        this.owner = owner;
        file = new File(context.getApplicationInfo().nativeLibraryDir, "libtuntap.so");
        folder = context.getFilesDir();
    }

    void start() {
        new Thread(this::keep, "program").start();
    }

    /** Ends the program: it goes when its link is closed. */
    synchronized void close() {
        closed = true;
        closeLink();
        notifyAll();
    }

    /**
     * Sends a message, with the descriptor of the adapter when it has one.
     * With no program there is nobody to tell: a new one is told everything.
     */
    synchronized void send(JSONObject message, FileDescriptor adapter) {
        if (link == null) {
            return;
        }
        try {
            if (adapter != null) {
                link.setFileDescriptorsForSend(new FileDescriptor[] {adapter});
            }
            link.getOutputStream().write((message + "\n").getBytes(StandardCharsets.UTF_8));
            link.setFileDescriptorsForSend(null);
        } catch (IOException e) {
            Log.w(TAG, "telling the program", e); // It ends, and another one is started.
        }
    }

    private void keep() {
        long wait = FIRST_WAIT;
        while (true) {
            long began = System.nanoTime();
            try {
                run();
            } catch (IOException e) {
                Log.e(TAG, "the program", e);
            }
            synchronized (this) {
                closeLink();
                if (closed) {
                    return;
                }
            }
            owner.onEnded(this);
            if ((System.nanoTime() - began) / 1_000_000 > RAN_WELL) {
                wait = FIRST_WAIT;
            }
            synchronized (this) {
                try {
                    if (!closed) {
                        wait(wait);
                    }
                } catch (InterruptedException e) {
                    return;
                }
                if (closed) {
                    return;
                }
            }
            wait = Math.min(2 * wait, LONGEST_WAIT);
        }
    }

    /** Runs the program once, until it ends. */
    private void run() throws IOException {
        Process process = new ProcessBuilder(file.getPath(), folder.getPath())
                .redirectErrorStream(true).start();
        String last = "";
        try (BufferedReader out = new BufferedReader(
                new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
            // The program writes its log to a file of its own too. It is read
            // here to its end, for a program whose output nobody reads stops.
            for (String line; (line = out.readLine()) != null; last = line) {
                if (line.equals("ready")) {
                    connect();
                }
            }
        } finally {
            process.destroy();
            try {
                int code = process.waitFor();
                if (code != 0) {
                    Log.w(TAG, "the program ended with " + code + ": " + last);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private void connect() throws IOException {
        LocalSocket s = new LocalSocket();
        synchronized (this) {
            if (closed) {
                throw new IOException("tuntap was turned off");
            }
            s.connect(new LocalSocketAddress(new File(folder, "app.sock").getPath(),
                    LocalSocketAddress.Namespace.FILESYSTEM));
            link = s;
        }
        InputStream in = s.getInputStream();
        new Thread(() -> read(in), "link").start();
    }

    /** Reads what the program says, until the link ends. */
    private void read(InputStream in) {
        try (BufferedReader lines = new BufferedReader(
                new InputStreamReader(in, StandardCharsets.UTF_8))) {
            for (String line; (line = lines.readLine()) != null; ) {
                JSONObject m = new JSONObject(line);
                if (m.has("settings")) {
                    owner.onSettings(this, m.getJSONObject("settings"));
                }
                if (m.has("up")) {
                    owner.onUp(this, m.getBoolean("up"), m.optString("error"));
                }
            }
        } catch (IOException e) {
            Log.i(TAG, "the link ended: " + e.getMessage());
        } catch (JSONException e) {
            Log.e(TAG, "the program said what is not understood", e);
        }
    }

    /** The caller has the lock. */
    private void closeLink() {
        if (link == null) {
            return;
        }
        try {
            // A close alone does not end the thread that reads the link.
            link.shutdownInput();
            link.shutdownOutput();
        } catch (IOException e) {
            Log.i(TAG, "ending the link: " + e.getMessage());
        }
        try {
            link.close();
        } catch (IOException e) {
            Log.i(TAG, "closing the link: " + e.getMessage());
        }
        link = null;
    }
}
