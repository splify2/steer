// SPDX-License-Identifier: GPL-3.0-only
final class ChannelTest {
    private int calls;
    private Thread owner = Thread.currentThread();
    private int workerCalls;
    public synchronized boolean protect(int fd) {
        if (fd < 0) throw new AssertionError();
        if (owner != Thread.currentThread()) workerCalls++;
        calls++;
        if (calls == 3) throw new IllegalStateException("revoked");
        if (calls == 5) revokeInsideProtect();
        return calls != 2;
    }
    private native void revokeInsideProtect();
    private native void exercise();
    public static void main(String[] args) {
        System.loadLibrary("steer-channel-test");
        for (int i=0; i<32; ++i) {
            ChannelTest service = new ChannelTest();
            service.exercise();
            if (service.calls != 5 || service.workerCalls != 4) throw new AssertionError();
        }
        System.out.println("PASS JNI: 32 grants, native and attached threads, protect false, exception, reentrant revoke, join");
    }
}
