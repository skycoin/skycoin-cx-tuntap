package com.skycoin.tuntap;

import android.content.Context;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructTimeval;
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
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArraySet;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * The Go program (libtuntap.so) and the link to it (mobile/link.go). There
 * is one in the app: the service has it while tuntap is on, and the screen
 * while it is seen. It is started again each time that it ends, until nobody
 * has it any more.
 */
final class Program {
    /** Who has the program. It is called from the threads of the program. */
    interface Owner {
        /** The program runs, and says what the adapter is to be made with. */
        default void onSettings(Program from, JSONObject settings) {}

        default void onUp(Program from, boolean up, String error) {}

        /** The file of the program that decides, and "" for none. */
        default void onDecides(Program from, String file) {}

        default void onEnded(Program from) {}
    }

    private static final String TAG = "tuntap";
    private static final long FIRST_WAIT = 1000;
    private static final long LONGEST_WAIT = 30_000;
    /** A program that ran this long did not fail at its start. */
    private static final long RAN_WELL = 60_000;
    /**
     * How long the program may take to end after its link was closed. It ends
     * the CX programs first, which have 5 seconds (cxmgr, StopTimeout).
     */
    private static final long ENDS_WITHIN = 10_000;
    /** How long it may take to be gone after its last word, or after it was killed. */
    private static final long GONE_WITHIN = 2000;
    /** How long a message may wait to be read. The main thread sends some. */
    private static final long TAKEN_WITHIN = 2000;
    /** How many calls of the page may be without an answer (mobile/run_android.go, maxCalls). */
    private static final int MOST_ASKED = 32;

    // Under the lock of the class.
    private static Program current;
    private static Thread last;

    private final CopyOnWriteArraySet<Owner> owners = new CopyOnWriteArraySet<>();
    private final Apps apps;
    private final File file;
    private final File folder;

    // Under the lock of this object.
    private boolean closed;
    /** The program was started, and its link will be there. */
    private boolean starting = true;
    /** The process, until it is told to end. */
    private Process process;
    /** The number of the process, once its link is there, and 0 before. */
    private int pid;
    private LocalSocket link;
    private JSONObject settings;
    /** What was asked before the link was there. */
    private final List<JSONObject> early = new ArrayList<>();
    private final Map<Long, Consumer<String>> asked = new HashMap<>();
    private long lastAsked;

    /** The thread that reads the link. Only the thread of keep has it. */
    private Thread reader;

    private Program(Context context) {
        apps = new Apps(context);
        file = new File(context.getApplicationInfo().nativeLibraryDir, "libtuntap.so");
        folder = context.getFilesDir();
    }

    /** Gives the program to owner, and starts it when it does not run. */
    static synchronized Program take(Context context, Owner owner) {
        if (current == null) {
            Program program = new Program(context.getApplicationContext());
            Thread before = last;
            last = new Thread(() -> program.keep(before), "program");
            current = program;
            last.start();
        }
        current.owners.add(owner);
        return current;
    }

    /** Owner needs the program no more. It ends when nobody does. */
    static synchronized void leave(Owner owner) {
        if (current != null && current.owners.remove(owner) && current.owners.isEmpty()) {
            current.close();
            current = null;
        }
    }

    private void close() {
        synchronized (this) {
            closed = true;
            end();
            notifyAll();
        }
        apps.close();
    }

    /**
     * Ends the process: it goes when its link is closed, and one that hangs is
     * killed. Nothing waits for it here. The caller has the lock.
     */
    private void end() {
        closeLink();
        if (process == null) {
            return;
        }
        Process ending = process;
        process = null;
        int number = pid;
        new Thread(() -> {
            try {
                if (!ending.waitFor(ENDS_WITHIN, TimeUnit.MILLISECONDS)) {
                    Log.w(TAG, "the program does not end, and is killed");
                    kill(ending, number);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }, "end").start();
    }

    /**
     * Kills the process, which was not gone a moment ago. On Android
     * destroyForcibly only asks it to end (SIGTERM), and one that hangs may
     * not hear that. It is all there is before the link says the number.
     */
    private static void kill(Process process, int number) {
        if (number > 0) {
            android.os.Process.killProcess(number);
        }
        process.destroyForcibly();
    }

    /** What the program that runs now said, and null when it did not yet. */
    synchronized JSONObject settings() {
        return settings;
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
            // It ended, or reads nothing any more. Another one is started.
            Log.w(TAG, "telling the program", e);
            end();
        }
    }

    /** Passes a call of the page on. The answer is JSON, and comes from a thread of its own. */
    void call(String name, JSONObject args, Consumer<String> answer) {
        String refused;
        synchronized (this) {
            if (!starting && link == null) {
                refused = "CX TUNTAP is being started again.";
            } else if (asked.size() >= MOST_ASKED) {
                refused = "CX TUNTAP is busy. Try it again.";
            } else {
                lastAsked++;
                asked.put(lastAsked, answer);
                JSONObject message = message("call",
                        message("id", lastAsked, "name", name, "args", args));
                if (link == null) {
                    early.add(message);
                } else {
                    send(message, null);
                }
                return;
            }
        }
        answer.accept(error(refused));
    }

    static String error(String text) {
        return message("error", text).toString();
    }

    /** An object of names and values. */
    static JSONObject message(Object... pairs) {
        JSONObject m = new JSONObject();
        try {
            for (int i = 0; i < pairs.length; i += 2) {
                m.put((String) pairs[i], pairs[i + 1]);
            }
        } catch (JSONException e) {
            throw new AssertionError(e);
        }
        return m;
    }

    private void keep(Thread before) {
        try {
            if (before != null) {
                // Two programs would have one folder and one socket.
                before.join();
            }
            long wait = FIRST_WAIT;
            while (true) {
                long began = System.nanoTime();
                try {
                    run();
                } catch (IOException e) {
                    Log.e(TAG, "the program", e);
                }
                ended();
                for (Owner o : owners) {
                    o.onEnded(this);
                }
                if ((System.nanoTime() - began) / 1_000_000 > RAN_WELL) {
                    wait = FIRST_WAIT;
                }
                synchronized (this) {
                    if (!closed) {
                        wait(wait);
                    }
                    if (closed) {
                        return;
                    }
                    starting = true;
                }
                wait = Math.min(2 * wait, LONGEST_WAIT);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** Nobody answers any more what was asked. */
    private void ended() {
        List<Consumer<String>> left;
        synchronized (this) {
            closeLink();
            starting = false;
            settings = null;
            early.clear();
            left = new ArrayList<>(asked.values());
            asked.clear();
        }
        for (Consumer<String> answer : left) {
            answer.accept(error("CX TUNTAP ended, and is started again."));
        }
    }

    /** Runs the program once, until it ends. */
    private void run() throws IOException, InterruptedException {
        Process now;
        synchronized (this) {
            if (closed) {
                return;
            }
            now = new ProcessBuilder(file.getPath(), folder.getPath())
                    .redirectErrorStream(true).start();
            process = now;
            pid = 0;
        }
        String last = "";
        try (BufferedReader out = new BufferedReader(
                new InputStreamReader(now.getInputStream(), StandardCharsets.UTF_8))) {
            // The program writes its log to a file of its own too. It is read
            // here to its end, for a program whose output nobody reads stops.
            for (String line; (line = out.readLine()) != null; last = line) {
                if (line.equals("ready")) {
                    connect();
                }
            }
        } finally {
            gone(now, last);
            synchronized (this) {
                process = null;
                closeLink();
            }
            if (reader != null) {
                // What the program said last is not heard after its end.
                reader.join();
                reader = null;
            }
        }
    }

    /** Waits until the process is gone, and kills it when it stays. */
    private void gone(Process process, String last) throws InterruptedException {
        boolean gone = process.waitFor(GONE_WITHIN, TimeUnit.MILLISECONDS);
        if (!gone) {
            int number;
            synchronized (this) {
                number = pid;
            }
            kill(process, number);
            gone = process.waitFor(GONE_WITHIN, TimeUnit.MILLISECONDS);
        }
        if (!gone) {
            // The kernel still has it. It runs no more, so it is not in the
            // way of the next one.
            Log.e(TAG, "the program was killed, and is not gone yet");
        } else if (process.exitValue() != 0) {
            Log.w(TAG, "the program ended with " + process.exitValue() + ": " + last);
        }
        process.destroy(); // It closes the streams.
    }

    private void connect() throws IOException {
        LocalSocket s = new LocalSocket();
        synchronized (this) {
            if (closed) {
                throw new IOException("CX TUNTAP was turned off");
            }
            s.connect(new LocalSocketAddress(new File(folder, "app.sock").getPath(),
                    LocalSocketAddress.Namespace.FILESYSTEM));
            link = s;
            pid = s.getPeerCredentials().getPid();
            starting = false;
            try {
                // A program that hangs must not hold up the one who sends,
                // who has the lock.
                Os.setsockoptTimeval(s.getFileDescriptor(), OsConstants.SOL_SOCKET,
                        OsConstants.SO_SNDTIMEO, StructTimeval.fromMillis(TAKEN_WITHIN));
            } catch (ErrnoException e) {
                throw new IOException("the link", e);
            }
            InputStream in = s.getInputStream();
            reader = new Thread(() -> read(s, in), "link");
            reader.start();
            for (JSONObject message : early) {
                send(message, null);
            }
            early.clear();
        }
    }

    /** Reads what the program says, until the link ends, and the program with it. */
    private void read(LocalSocket from, InputStream in) {
        try (BufferedReader lines = new BufferedReader(
                new InputStreamReader(in, StandardCharsets.UTF_8))) {
            for (String line; (line = lines.readLine()) != null; ) {
                hear(new JSONObject(line));
            }
        } catch (IOException e) {
            Log.i(TAG, "the link ended: " + e.getMessage());
        } catch (JSONException e) {
            Log.e(TAG, "the program said what is not understood", e);
        }
        synchronized (this) {
            // Nobody hears the program any more.
            if (link == from) {
                end();
            }
        }
    }

    private void hear(JSONObject m) throws JSONException {
        if (m.has("who")) {
            apps.ask(m.getJSONObject("who"), app -> send(message("app", app), null));
        }
        if (m.has("answer")) {
            JSONObject answer = m.getJSONObject("answer");
            Consumer<String> to;
            synchronized (this) {
                to = asked.remove(answer.getLong("id"));
            }
            if (to != null) {
                to.accept(answer.getJSONObject("body").toString());
            }
        }
        if (m.has("settings")) {
            synchronized (this) {
                settings = m.getJSONObject("settings");
            }
            for (Owner o : owners) {
                o.onSettings(this, m.getJSONObject("settings"));
            }
        }
        if (m.has("decides")) {
            for (Owner o : owners) {
                o.onDecides(this, m.getString("decides"));
            }
        }
        if (m.has("up")) {
            for (Owner o : owners) {
                o.onUp(this, m.getBoolean("up"), m.optString("error"));
            }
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
