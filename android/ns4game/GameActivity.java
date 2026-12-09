package org.ns4.game;

import android.app.Activity;
import android.os.Bundle;
import android.view.Gravity;
import android.view.InputDevice;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.Surface;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.Toast;
import android.widget.TextView;
import android.os.SystemClock;
import java.util.Locale;
import java.io.File;
import java.util.HashMap;

public final class GameActivity extends Activity implements SurfaceHolder.Callback,
        android.hardware.input.InputManager.InputDeviceListener {
    static { System.loadLibrary("ns4game"); }
    private static native void start(String files, String content, boolean fixture, boolean referencePerf);
    private static native void surface(Surface window);
    private static native void pad(int buttons, int x, int y, int rx, int ry, boolean confirm);
    private static native int status();
    private static native long[] fpsCounters();
    private static native void stop();
    private static final class DevicePad {
        int buttons, hat, triggers;
        final int[] axes = new int[4];
    }
    private final HashMap<Integer, DevicePad> devices = new HashMap<>();
    private int touchButtons;
    private InputDevice activeDevice;
    private boolean started;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().getDecorView().setSystemUiVisibility(5894);
        getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        boolean fixture = getIntent().getBooleanExtra("wsi-fixture", false);
        FrameLayout root = new FrameLayout(this);
        SurfaceView display = new SurfaceView(this);
        root.addView(display, new FrameLayout.LayoutParams(-1, -1));
        display.getHolder().addCallback(this);
        if (!fixture) {
            addControls(root, Gravity.BOTTOM | Gravity.START,
                new String[]{"←","↑","↓","→","−","L","ZL"}, new int[]{12,13,15,14,11,6,8});
            addControls(root, Gravity.BOTTOM | Gravity.END,
                new String[]{"Y","X","B","A","+","R","ZR"}, new int[]{3,2,1,0,10,7,9});
            addFps(root);
        }
        setContentView(root);
        File content = new File(getFilesDir(),"content");
        if (!fixture && !new File(content, "program.nca").isFile()) {
            Toast.makeText(this, "Dados da variante original ausentes", Toast.LENGTH_LONG).show();
            return;
        }
        start(getFilesDir().getPath(), content.getPath(), fixture, getIntent().getBooleanExtra("reference-perf", false));
        started = true;
        if (display.getHolder().getSurface().isValid()) surface(display.getHolder().getSurface());
        ((android.hardware.input.InputManager)getSystemService(INPUT_SERVICE))
            .registerInputDeviceListener(this, null);
        display.postDelayed(new Runnable() {
            @Override public void run() {
                if (isFinishing() || isDestroyed()) return;
                int result = status();
                if (result < 0) display.postDelayed(this, 2000);
                else Toast.makeText(GameActivity.this, "Sessão encerrada ("+result+")", Toast.LENGTH_LONG).show();
            }
        }, 2000);
    }
    private void addFps(FrameLayout root) {
        TextView meter = new TextView(this);
        meter.setText("FPS: 0.0  |  VI: 0.0");
        meter.setTextColor(0xffffffff);
        meter.setTextSize(12);
        meter.setTypeface(android.graphics.Typeface.MONOSPACE);
        meter.setBackgroundColor(0x99000000);
        int dp = Math.max(1, Math.round(6 * getResources().getDisplayMetrics().density));
        meter.setPadding(dp, dp/2, dp, dp/2);
        meter.setClickable(false); meter.setFocusable(false);
        FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(-2,-2,Gravity.TOP | Gravity.END);
        lp.setMargins(dp,dp,dp,dp); root.addView(meter,lp);
        meter.post(new Runnable() {
            final FrameRateWindow history = new FrameRateWindow();
            int samples;
            @Override public void run() {
                if (isFinishing() || isDestroyed()) return;
                long[] counts=fpsCounters();
                if(counts!=null && counts.length==2) {
                    double[] rates=history.update(SystemClock.elapsedRealtime(),counts[0],counts[1]);
                    meter.setText(String.format(Locale.US,"FPS: %.1f  |  VI: %.1f",rates[0],rates[1]));
                    if(++samples%5==0) android.util.Log.i("NS4Native",String.format(Locale.US,
                        "NS4_NATIVE_FPS present=%.3f vi=%.3f present_count=%d vi_count=%d",rates[0],rates[1],counts[0],counts[1]));
                }
                meter.postDelayed(this,1000);
            }
        });
    }
    private void addControls(FrameLayout root, int gravity, String[] names, int[] bits) {
        LinearLayout controls = new LinearLayout(this);
        controls.setOrientation(LinearLayout.VERTICAL);
        for (int row = 0; row < 2; row++) {
            LinearLayout line = new LinearLayout(this);
            for (int i = row*4; i < Math.min(row*4+4, names.length); i++) {
                Button button = new Button(this);
                button.setText(names[i]);
                button.setPadding(0,0,0,0);
                button.setAlpha(.48f);
                int width = (int)(47 * getResources().getDisplayMetrics().density);
                line.addView(button,new LinearLayout.LayoutParams(width,width));
                final int mask = 1<<bits[i];
                button.setOnTouchListener((view,event) -> {
                    int action = event.getActionMasked();
                    if (action == MotionEvent.ACTION_DOWN) {
                        touchButtons |= mask;
                        send(mask==1 || mask==(1<<10));
                    } else if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) {
                        touchButtons &= ~mask; send(false);
                    }
                    return true;
                });
            }
            controls.addView(line);
        }
        root.addView(controls,new FrameLayout.LayoutParams(-2,-2,gravity));
    }
    @Override public void surfaceCreated(SurfaceHolder h) {}
    @Override public void surfaceChanged(SurfaceHolder h,int format,int width,int height) {
        if (started) surface(h.getSurface());
    }
    @Override public void surfaceDestroyed(SurfaceHolder h) { if (started) surface(null); }
    private static int mask(int key) {
        switch (key) {
            case KeyEvent.KEYCODE_BUTTON_A:return 1;
            case KeyEvent.KEYCODE_BUTTON_B:return 2;
            case KeyEvent.KEYCODE_BUTTON_X:return 4;
            case KeyEvent.KEYCODE_BUTTON_Y:return 8;
            case KeyEvent.KEYCODE_BUTTON_THUMBL:return 1<<4;
            case KeyEvent.KEYCODE_BUTTON_THUMBR:return 1<<5;
            case KeyEvent.KEYCODE_BUTTON_L1:return 1<<6;
            case KeyEvent.KEYCODE_BUTTON_R1:return 1<<7;
            case KeyEvent.KEYCODE_BUTTON_L2:return 1<<8;
            case KeyEvent.KEYCODE_BUTTON_R2:return 1<<9;
            case KeyEvent.KEYCODE_BUTTON_START:return 1<<10;
            case KeyEvent.KEYCODE_BUTTON_SELECT:return 1<<11;
            case KeyEvent.KEYCODE_DPAD_LEFT:return 1<<12;
            case KeyEvent.KEYCODE_DPAD_UP:return 1<<13;
            case KeyEvent.KEYCODE_DPAD_RIGHT:return 1<<14;
            case KeyEvent.KEYCODE_DPAD_DOWN:return 1<<15;
            default:return 0;
        }
    }
    private void send(boolean confirm) {
        if (!started) return;
        int buttons = touchButtons;
        for (DevicePad p:devices.values()) buttons |= p.buttons | p.hat | p.triggers;
        DevicePad p = activeDevice == null ? null : devices.get(activeDevice.getId());
        pad(buttons,p==null?0:p.axes[0],p==null?0:p.axes[1],p==null?0:p.axes[2],p==null?0:p.axes[3],confirm);
    }
    @Override public boolean dispatchKeyEvent(KeyEvent e) {
        int bit = mask(e.getKeyCode());
        if (bit==0 || (e.getAction()!=KeyEvent.ACTION_DOWN && e.getAction()!=KeyEvent.ACTION_UP))
            return super.dispatchKeyEvent(e);
        DevicePad p = devices.computeIfAbsent(e.getDeviceId(), key -> new DevicePad());
        boolean down = e.getAction()==KeyEvent.ACTION_DOWN;
        boolean changed = down ? (p.buttons&bit)==0 : (p.buttons&bit)!=0;
        if (down) p.buttons |= bit; else p.buttons &= ~bit;
        if (changed) send(down && (bit==1 || bit==(1<<10)));
        return true;
    }
    private static int axis(MotionEvent event,int id,boolean reverse) {
        float value=event.getAxisValue(id);
        InputDevice device=event.getDevice();
        InputDevice.MotionRange range=device==null?null:device.getMotionRange(id,event.getSource());
        float dead=range==null?.15f:Math.max(.12f,range.getFlat());
        if (Math.abs(value)<dead) return 0;
        return Math.round((reverse?-1:1)*Math.max(-1,Math.min(1,value))*32767);
    }
    @Override public boolean onGenericMotionEvent(MotionEvent e) {
        if ((e.getSource()&InputDevice.SOURCE_JOYSTICK)!=InputDevice.SOURCE_JOYSTICK)
            return super.onGenericMotionEvent(e);
        activeDevice=e.getDevice();
        DevicePad p=devices.computeIfAbsent(e.getDeviceId(), key -> new DevicePad());
        p.axes[0]=axis(e,MotionEvent.AXIS_X,false);
        p.axes[1]=axis(e,MotionEvent.AXIS_Y,true);
        p.axes[2]=axis(e,MotionEvent.AXIS_Z,false);
        p.axes[3]=axis(e,MotionEvent.AXIS_RZ,true);
        int x=axis(e,MotionEvent.AXIS_HAT_X,false),y=axis(e,MotionEvent.AXIS_HAT_Y,false);
        p.hat=(x<0?1<<12:x>0?1<<14:0)|(y<0?1<<13:y>0?1<<15:0);
        p.triggers=(e.getAxisValue(MotionEvent.AXIS_LTRIGGER)>.5f?1<<8:0)|
            (e.getAxisValue(MotionEvent.AXIS_RTRIGGER)>.5f?1<<9:0);
        send(false);
        return true;
    }
    @Override public void onInputDeviceAdded(int id) {}
    @Override public void onInputDeviceChanged(int id) {onInputDeviceRemoved(id);}
    @Override public void onInputDeviceRemoved(int id) {devices.remove(id);send(false);}
    private void releaseControls() {devices.clear();activeDevice=null;touchButtons=0;send(false);}
    @Override public void onWindowFocusChanged(boolean focus) {
        super.onWindowFocusChanged(focus);
        if (!focus) releaseControls();
    }
    @Override protected void onPause() {releaseControls();super.onPause();}
    @Override public void onBackPressed() {if(started) stop();finish();}
    @Override protected void onDestroy() {
        ((android.hardware.input.InputManager)getSystemService(INPUT_SERVICE)).unregisterInputDeviceListener(this);
        super.onDestroy();
    }
}
