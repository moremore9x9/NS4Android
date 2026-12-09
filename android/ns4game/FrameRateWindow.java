package org.ns4.game;
import java.util.ArrayDeque;
// Janela monotônica de até quatro segundos. Contadores cumulativos, não
// callbacks da UI nem vsync. Reiniciar ao detectar uma sessão diferente.
final class FrameRateWindow {
    private final ArrayDeque<long[]> history = new ArrayDeque<>();
    double[] update(long now, long present, long vi) {
        long[] last=history.peekLast();
        if(last!=null && (now<=last[0] || present<last[1] || vi<last[2])) history.clear();
        history.addLast(new long[]{now,present,vi});
        while(history.size()>1 && (now-history.peekFirst()[0]>4000 || history.size()>8)) history.removeFirst();
        long[] oldest=history.peekFirst();
        double seconds=(now-oldest[0])/1000.0;
        return seconds>0 ? new double[]{(present-oldest[1])/seconds,(vi-oldest[2])/seconds}:new double[]{0,0};
    }
}
