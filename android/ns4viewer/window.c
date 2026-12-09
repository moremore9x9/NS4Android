#include <android/native_window_jni.h>
#include <stdint.h>
#include <string.h>

JNIEXPORT jint JNICALL Java_org_ns4_debugviewer_Viewer_post(
    JNIEnv *env, jclass type, jobject surface, jint width, jint height, jbyteArray pixels) {
    (void)type;
    if (width <= 0 || height <= 0 || width > 2048 || height > 2048 ||
        (*env)->GetArrayLength(env, pixels) != width * height * 4) return -1;
    ANativeWindow *window = ANativeWindow_fromSurface(env, surface);
    if (!window) return -2;
    int result = ANativeWindow_setBuffersGeometry(window, width, height, WINDOW_FORMAT_RGBA_8888);
    ANativeWindow_Buffer buffer;
    if (!result) result = ANativeWindow_lock(window, &buffer, NULL);
    if (!result) {
        if (buffer.width != width || buffer.height != height || buffer.stride < width ||
            buffer.format != WINDOW_FORMAT_RGBA_8888) {
            ANativeWindow_unlockAndPost(window);
            result = -3;
        } else {
            for (int y = 0; y < height; ++y)
                (*env)->GetByteArrayRegion(env, pixels, y * width * 4, width * 4,
                    (jbyte *)buffer.bits + (size_t)y * buffer.stride * 4);
            const int status = ANativeWindow_unlockAndPost(window);
            result = status ? status : buffer.stride;
        }
    }
    ANativeWindow_release(window);
    return result;
}
