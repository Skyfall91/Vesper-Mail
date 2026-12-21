#include <jni.h>
#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

extern "C" int32_t vesper_setup_local(const char *, const char *, const char *);
extern "C" void *vesper_service_start(const char *);
extern "C" void vesper_service_stop(void *);

static std::string read_utf8(JNIEnv *env, jbyteArray value) {
    if (value == nullptr) return {};
    const jsize length = env->GetArrayLength(value);
    std::string result(static_cast<size_t>(length), '\0');
    env->GetByteArrayRegion(value, 0, length, reinterpret_cast<jbyte *>(result.data()));
    if (env->ExceptionCheck()) return {};
    return result;
}

static bool c_string(const std::string &value, std::vector<char> &output) {
    if (value.empty() || value.find('\0') != std::string::npos) return false;
    output.assign(value.begin(), value.end());
    output.push_back('\0');
    return true;
}

static void wipe_secret(std::vector<char> &secret) {
    volatile char *bytes = secret.data();
    for (size_t i = 0; i < secret.size(); ++i) bytes[i] = 0;
}

extern "C" JNIEXPORT jint JNICALL
Java_io_vespermail_NativeBridge_createMailbox(JNIEnv *env, jobject, jbyteArray path,
                                               jbyteArray mailbox_name,
                                               jbyteArray password) {
    std::vector<char> p, name, secret;
    if (!c_string(read_utf8(env, path), p) || !c_string(read_utf8(env, mailbox_name), name) ||
        !c_string(read_utf8(env, password), secret)) return 1;
    const jint result = vesper_setup_local(p.data(), name.data(), secret.data());
    wipe_secret(secret);
    return result;
}

extern "C" JNIEXPORT jlong JNICALL
Java_io_vespermail_NativeBridge_startService(JNIEnv *env, jobject, jbyteArray path) {
    std::vector<char> p;
    if (!c_string(read_utf8(env, path), p)) return 0;
    return reinterpret_cast<jlong>(vesper_service_start(p.data()));
}

extern "C" JNIEXPORT void JNICALL
Java_io_vespermail_NativeBridge_stopService(JNIEnv *, jobject, jlong handle) {
    if (handle != 0) vesper_service_stop(reinterpret_cast<void *>(handle));
}
