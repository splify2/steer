// SPDX-License-Identifier: GPL-3.0-only
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

final class ChannelTest {
    private int calls;
    private Thread owner = Thread.currentThread();
    private int workerCalls;
    private final CountDownLatch entered = new CountDownLatch(1);
    private final CountDownLatch released = new CountDownLatch(1);
    private boolean concurrent;
    private volatile boolean completed;

    private static void await(CountDownLatch latch) {
        try {
            if (!latch.await(5, TimeUnit.SECONDS)) throw new AssertionError("lifecycle timeout");
        } catch (InterruptedException error) {
            throw new AssertionError(error);
        }
    }

    private void ownerRevoke() {
        if (Thread.currentThread() != owner) throw new AssertionError();
        await(entered);
        revokeInsideProtect();
        released.countDown();
    }

    public synchronized boolean protect(int fd) {
        if (fd < 0) throw new AssertionError();
        if (owner != Thread.currentThread()) workerCalls++;
        calls++;
        if (concurrent) {
            entered.countDown();
            await(released);
            completed = true;
            return true;
        }
        if (calls == 3) throw new IllegalStateException("revoked");
        if (calls == 5) revokeInsideProtect();
        return calls != 2;
    }
    private native void revokeInsideProtect();
    private native void exercise();
    private native void race(boolean awg);
    public static void main(String[] args) {
        System.loadLibrary("steer-channel-test");
        for (int i=0; i<32; ++i) {
            ChannelTest service = new ChannelTest();
            service.exercise();
            if (service.calls != 5 || service.workerCalls != 4) throw new AssertionError();
            for (boolean awg : new boolean[]{true, false}) {
                service = new ChannelTest();
                service.concurrent = true;
                service.race(awg);
                if (!service.completed || service.calls != 1 || service.workerCalls != 1)
                    throw new AssertionError();
            }
        }
        System.out.println("PASS JNI: 32 grants, native and attached threads, protect false, exception, reentrant revoke, join");
        System.out.println("PASS JNI: 64 owner revocations while AWG or xsteer protect is pending");
    }
}
