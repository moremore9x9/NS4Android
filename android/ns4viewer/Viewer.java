package org.ns4.debugviewer;

import android.app.Activity;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Color;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import android.os.Bundle;
import android.util.Log;
import android.view.Surface;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.WindowManager;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.security.SecureRandom;
import java.io.IOException;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.util.Properties;

public final class Viewer extends Activity implements SurfaceHolder.Callback {
    static { System.loadLibrary("ns4window"); }
    private static native int post(Surface surface, int width, int height, byte[] rgba);
    private static final String TAG = "NS4Viewer";
    private volatile Surface surface;
    private ServerSocket server;
    private Socket active;
    private boolean closing;
    private TextView status;
    private SurfaceView display;
    private int posts;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        column.setPadding(10, 0, 10, 10);
        column.setBackgroundColor(0xff31584c);
        status = new TextView(this);
        status.setTextColor(Color.WHITE);
        status.setText("NS4 VI · aguardando framebuffer");
        column.addView(status);
        display = new SurfaceView(this);
        display.getHolder().addCallback(this);
        column.addView(display, new LinearLayout.LayoutParams(-1, 0, 1));
        setContentView(column);
        if (getIntent().getBooleanExtra("snapshot", false)) return;
        try {
            byte[] tokenBytes = new byte[64];
            try (DataInputStream in = new DataInputStream(openFileInput("vi-session-token"))) {
                in.readFully(tokenBytes);
                if (in.read() != -1) throw new IOException("token length");
            }
            final String token = new String(tokenBytes, StandardCharsets.US_ASCII);
            if (!token.matches("[a-f0-9]{64}")) throw new IOException("token format");
            server = new ServerSocket();
            server.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 4);
            final ServerSocket listener = server;
            Log.i(TAG, "listener_ready transport=tcp-loopback port=" + listener.getLocalPort() + " uid=" + android.os.Process.myUid());
            new Thread(() -> receive(listener, token), "ns4-vi").start();
        } catch (IOException error) {
            status.setText("Canal VI indisponível");
            Log.e(TAG, "listen", error);
        }
    }

    private void receive(ServerSocket listener, String token) {
        while (true) {
            try (Socket client = listener.accept()) {
                synchronized (this) {
                    if (closing) return;
                    active = client;
                }
                try {
                    client.setSoTimeout(750);
                    DataInputStream input = new DataInputStream(client.getInputStream());
                    byte[] nonceBytes = new byte[64];
                    input.readFully(nonceBytes);
                    String nonce = new String(nonceBytes, StandardCharsets.US_ASCII);
                    if (!nonce.matches("[a-f0-9]{64}")) throw new IOException("session nonce");
                    byte[] random = new byte[32];
                    new SecureRandom().nextBytes(random);
                    String serverNonce = hex(random);
                    client.getOutputStream().write(serverNonce.getBytes(StandardCharsets.US_ASCII));
                    nonce += serverNonce;
                    client.getOutputStream().write(proof(token, "server", nonce));
                    client.getOutputStream().flush();
                    byte[] presented = new byte[64];
                    input.readFully(presented);
                    if (!MessageDigest.isEqual(proof(token, "client", nonce), presented)) throw new IOException("session authentication");
                    int magic = input.readInt();
                    if (magic == 0x4e533450) { // NS4P: autenticação sem framebuffer/guest.
                        DataOutputStream out = new DataOutputStream(client.getOutputStream());
                        out.writeInt(magic);out.flush();
                        Log.i(TAG, "session_probe_ok");
                    } else readFrame(input, magic);
                } catch (IOException | NoSuchAlgorithmException error) {
                    Log.w(TAG, "frame descartado", error);
                } finally {
                    synchronized (this) { active = null; }
                }
            } catch (IOException error) {
                synchronized (this) { if (!closing) Log.w(TAG, "accept", error); }
                return;
            }
        }
    }

    private static byte[] proof(String token, String role, String nonce) throws NoSuchAlgorithmException {
        byte[] key = new byte[32];
        for (int i = 0; i < key.length; ++i) key[i] = (byte) Integer.parseInt(token.substring(i*2, i*2+2), 16);
        Mac mac = Mac.getInstance("HmacSHA256");
        try { mac.init(new SecretKeySpec(key, "HmacSHA256")); }
        catch (InvalidKeyException error) { throw new NoSuchAlgorithmException("session key", error); }
        byte[] hash = mac.doFinal(("ns4viewer.v2:" + role + ":" + nonce).getBytes(StandardCharsets.US_ASCII));
        return hex(hash).getBytes(StandardCharsets.US_ASCII);
    }

    private static String hex(byte[] hash) {
        StringBuilder result = new StringBuilder(hash.length * 2);
        for (byte b : hash) {
            result.append(Character.forDigit((b & 255) >>> 4, 16));
            result.append(Character.forDigit(b & 15, 16));
        }
        return result.toString();
    }

    private void readFrame(DataInputStream input, int magic) throws IOException, NoSuchAlgorithmException {
        if (magic != 0x4e533446 || input.readInt() != 1) throw new IOException("header");
        int width = input.readInt(), height = input.readInt(), pitch = input.readInt();
        int format = input.readInt(), length = input.readInt();
        long sequence = input.readLong();
        int nvmap = input.readInt(), slot = input.readInt();
        int fenceId = input.readInt(), fenceValue = input.readInt();
        if (width < 1 || width > 2048 || height < 1 || height > 2048 || pitch != width * 4 ||
            format != 1 || length != pitch * height || length > 0x800000 ||
            sequence <= 0 || nvmap <= 0 || slot < 0 || slot >= 16) throw new IOException("geometry");
        byte[] hex = new byte[64];
        input.readFully(hex);
        String source = new String(hex, StandardCharsets.US_ASCII);
        if (!source.matches("[a-f0-9]{64}")) throw new IOException("source digest");
        input.readFully(hex);
        String rgba = new String(hex, StandardCharsets.US_ASCII);
        byte[] pixels = new byte[length];
        input.readFully(pixels);
        showFrame(width, height, sequence, nvmap, slot, fenceId, fenceValue, source, rgba, pixels, false);
    }

    private void displaySnapshot() {
        try (FileInputStream metadata = openFileInput("snapshot.meta")) {
            Properties info = new Properties();
            info.load(metadata);
            String path = getFileStreamPath("snapshot.png").getAbsolutePath();
            BitmapFactory.Options options = new BitmapFactory.Options();
            options.inJustDecodeBounds = true;
            BitmapFactory.decodeFile(path, options);
            if (options.outWidth < 1 || options.outWidth > 2048 || options.outHeight < 1 ||
                options.outHeight > 2048 || (long) options.outWidth * options.outHeight * 4 > 0x800000)
                throw new IOException("snapshot geometry");
            options.inJustDecodeBounds = false;
            options.inPremultiplied = false;
            Bitmap bitmap = BitmapFactory.decodeFile(path, options);
            if (bitmap == null) throw new IOException("snapshot PNG");
            int width = bitmap.getWidth(), height = bitmap.getHeight();
            if (width != Integer.parseInt(info.getProperty("width")) ||
                height != Integer.parseInt(info.getProperty("height"))) {
                bitmap.recycle();
                throw new IOException("snapshot dimensions");
            }
            int[] row = new int[width];
            byte[] pixels = new byte[width * height * 4];
            for (int y = 0; y < height; ++y) {
                bitmap.getPixels(row, 0, width, 0, y, width, 1);
                for (int x = 0; x < width; ++x) {
                    int pixel = row[x], offset = (y * width + x) * 4;
                    pixels[offset] = (byte) (pixel >> 16);
                    pixels[offset + 1] = (byte) (pixel >> 8);
                    pixels[offset + 2] = (byte) pixel;
                    pixels[offset + 3] = (byte) (pixel >>> 24);
                }
            }
            bitmap.recycle();
            showFrame(width, height, Long.parseLong(info.getProperty("seq")),
                Integer.parseInt(info.getProperty("nvmap")), Integer.parseInt(info.getProperty("slot")),
                Integer.parseInt(info.getProperty("fence_id")), Integer.parseInt(info.getProperty("fence_value")),
                info.getProperty("source_sha256"), info.getProperty("rgba_sha256"), pixels, true);
        } catch (IOException | NoSuchAlgorithmException | IllegalArgumentException error) {
            Log.w(TAG, "snapshot recusado", error);
        }
    }

    private void showFrame(int width, int height, long sequence, int nvmap, int slot, int fenceId,
            int fenceValue, String source, String rgba, byte[] pixels, boolean snapshot)
            throws IOException, NoSuchAlgorithmException {
        StringBuilder actual = new StringBuilder(64);
        for (byte item : MessageDigest.getInstance("SHA-256").digest(pixels)) {
            int value = item & 255;
            actual.append(Character.forDigit(value >>> 4, 16)).append(Character.forDigit(value & 15, 16));
        }
        if (source == null || !source.matches("[a-f0-9]{64}") || !actual.toString().equals(rgba))
            throw new IOException("frame digest");
        Surface target = surface;
        if (target == null || !target.isValid()) return;
        int stride = post(target, width, height, pixels);
        if (stride <= 0) {
            Log.w(TAG, "Surface post recusado " + stride);
            return;
        }
        int count = ++posts;
        Log.i(TAG, "mode=" + (snapshot ? "snapshot" : "live") + " posted_sequence=" + sequence + " source_nvmap=" + nvmap + " slot=" + slot +
            " fence=" + fenceId + ":" + fenceValue + " source_sha256=" + source + " rgba_sha256=" + rgba +
            " posted_size=" + width + "x" + height + " stride=" + stride + " posts=" + count);
        runOnUiThread(() -> {
            status.setText("NS4 VI · " + (snapshot ? "snapshot " : "frame ") + sequence + " · NVMap " +
                nvmap + " · " + width + "×" + height + " · posts " + count + "\nSHA " + source);
            if (display.getWidth() > 0 && display.getHeight() > 0) {
                float ratio = (float) width * display.getHeight() / ((float) height * display.getWidth());
                display.setScaleX(Math.min(1, ratio));
                display.setScaleY(Math.min(1, 1 / ratio));
            }
        });
    }

    @Override public void surfaceCreated(SurfaceHolder holder) {
        surface = holder.getSurface();
        Log.i(TAG, "surface_ready");
        if (getIntent().getBooleanExtra("snapshot", false))
            new Thread(this::displaySnapshot, "ns4-snapshot").start();
    }
    @Override public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {}
    @Override public void surfaceDestroyed(SurfaceHolder holder) { surface = null; }

    @Override protected synchronized void onDestroy() {
        closing = true;
        surface = null;
        try { if (active != null) active.close(); } catch (IOException ignored) {}
        try { if (server != null) server.close(); } catch (IOException ignored) {}
        super.onDestroy();
    }
}
