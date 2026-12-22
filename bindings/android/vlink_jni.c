/* Full Android JNI parity bridge sharing the single C11 libvlink_core & VeryPassBridge.
 * Strictly CheckJNI-safe; callers in VeryLink.kt serialize all Node/Session/Stream access
 * through a single shared ReentrantLock matching libvlink_core's single-threaded poll model. */
#include <jni.h>
#include <vlink/vlink.h>
#include "VeryPassBridge.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int is_reserved_msg_type(uint8_t t) {
    return t == 0x31u || t == 0x32u || t == 0x42u || t == 0x43u || (t >= 0x50u && t <= 0x56u);
}

/* ---- Node Lifecycle ---- */

JNIEXPORT jlong JNICALL
Java_com_verylink_sdk_VeryLink_nativeOpen(JNIEnv *env, jclass cls, jstring jHome,
                                          jstring jName, jstring jBindAddr,
                                          jboolean jDisableUdp, jboolean jLowMemory) {
    (void)cls;
    if (!jHome || !jName) return 0;
    const char *home = (*env)->GetStringUTFChars(env, jHome, NULL);
    if (!home) return 0;
    const char *name = (*env)->GetStringUTFChars(env, jName, NULL);
    if (!name) {
        (*env)->ReleaseStringUTFChars(env, jHome, home);
        return 0;
    }
    const char *bind_addr = NULL;
    if (jBindAddr) {
        bind_addr = (*env)->GetStringUTFChars(env, jBindAddr, NULL);
        if (!bind_addr) {
            (*env)->ReleaseStringUTFChars(env, jName, name);
            (*env)->ReleaseStringUTFChars(env, jHome, home);
            return 0;
        }
    }
    vlink_options opts = VLINK_OPTIONS_INIT;
    opts.config.identity_home = home;
    opts.config.identity_name = name;
    opts.config.bind_addr = bind_addr;
    opts.disable_udp = jDisableUdp ? 1 : 0;
    opts.low_memory_profile = jLowMemory ? 1 : 0;

    vlink_node *node = NULL;
    vlink_result rc = vlink_open(&opts, &node);
    if (bind_addr) (*env)->ReleaseStringUTFChars(env, jBindAddr, bind_addr);
    (*env)->ReleaseStringUTFChars(env, jName, name);
    (*env)->ReleaseStringUTFChars(env, jHome, home);
    return (rc == VLINK_OK && node) ? (jlong)(uintptr_t)node : 0;
}

JNIEXPORT void JNICALL
Java_com_verylink_sdk_VeryLink_nativeClose(JNIEnv *env, jclass cls, jlong handle) {
    (void)env; (void)cls;
    if (handle != 0) vlink_node_close((vlink_node *)(uintptr_t)handle);
}

JNIEXPORT jstring JNICALL
Java_com_verylink_sdk_VeryLink_nativePublicKey(JNIEnv *env, jclass cls, jlong handle) {
    (void)cls;
    if (handle == 0) return NULL;
    const char *pub = vlink_node_public_key((vlink_node *)(uintptr_t)handle);
    return pub ? (*env)->NewStringUTF(env, pub) : NULL;
}

JNIEXPORT jint JNICALL
Java_com_verylink_sdk_VeryLink_nativePoll(JNIEnv *env, jclass cls, jlong handle, jint timeoutMs) {
    (void)env; (void)cls;
    if (handle == 0) return -1;
    int ms = timeoutMs < 0 ? 0 : (timeoutMs > 60000 ? 60000 : (int)timeoutMs);
    return (jint)vlink_poll((vlink_node *)(uintptr_t)handle, ms);
}

JNIEXPORT jstring JNICALL
Java_com_verylink_sdk_VeryLink_nativePairingText(JNIEnv *env, jclass cls, jlong handle, jint ttlSec) {
    (void)cls;
    if (handle == 0 || ttlSec <= 0) return NULL;
    char *txt = vlink_pairing_text((vlink_node *)(uintptr_t)handle, (unsigned)ttlSec);
    if (!txt) return NULL;
    jstring out = (*env)->NewStringUTF(env, txt);
    vlink_free(txt);
    return out;
}

JNIEXPORT jlong JNICALL
Java_com_verylink_sdk_VeryLink_nativePairWithText(JNIEnv *env, jclass cls, jlong handle, jstring jText) {
    (void)cls;
    if (handle == 0 || !jText) return 0;
    const char *txt = (*env)->GetStringUTFChars(env, jText, NULL);
    if (!txt) return 0;
    vlink_session *s = NULL;
    const char *err = vlink_pair_with_text((vlink_node *)(uintptr_t)handle, txt, NULL, NULL, &s);
    (*env)->ReleaseStringUTFChars(env, jText, txt);
    if (err || !s) return 0;
    if (vlink_session_retain(s) != VLINK_OK) {
        vlink_session_close(s);
        return 0;
    }
    return (jlong)(uintptr_t)s;
}

JNIEXPORT jlong JNICALL
Java_com_verylink_sdk_VeryLink_nativeDialPeer(JNIEnv *env, jclass cls, jlong handle,
                                              jstring jPeerId, jstring jHost, jint port,
                                              jboolean jTcp, jint timeoutMs) {
    (void)cls;
    if (handle == 0 || !jPeerId || !jHost || port <= 0 || port > 65535) return 0;
    const char *peer = (*env)->GetStringUTFChars(env, jPeerId, NULL);
    if (!peer) return 0;
    const char *host = (*env)->GetStringUTFChars(env, jHost, NULL);
    if (!host) {
        (*env)->ReleaseStringUTFChars(env, jPeerId, peer);
        return 0;
    }
    vlink_dial_options dial = VLINK_DIAL_OPTIONS_INIT;
    dial.transport = jTcp ? VLINK_TRANSPORT_TCP : VLINK_TRANSPORT_UDP;
    dial.host = host;
    if (jTcp) dial.tcp_port = (uint16_t)port;
    else      dial.udp_port = (uint16_t)port;
    dial.timeout_ms = timeoutMs > 0 ? (uint32_t)timeoutMs : 5000u;

    vlink_session *s = NULL;
    vlink_result rc = vlink_dial_peer((vlink_node *)(uintptr_t)handle, peer, &dial, &s);
    (*env)->ReleaseStringUTFChars(env, jHost, host);
    (*env)->ReleaseStringUTFChars(env, jPeerId, peer);
    if (rc != VLINK_OK || !s) return 0;
    if (vlink_session_retain(s) != VLINK_OK) {
        vlink_session_close(s);
        return 0;
    }
    return (jlong)(uintptr_t)s;
}

/* ---- Session, 3-Lane Channels & Streams ---- */

JNIEXPORT void JNICALL
Java_com_verylink_sdk_VeryLink_nativeSessionClose(JNIEnv *env, jclass cls, jlong sh) {
    (void)env; (void)cls;
    if (sh == 0) return;
    vlink_session *s = (vlink_session *)(uintptr_t)sh;
    vlink_session_close(s);
    vlink_session_release(s);
}

JNIEXPORT jint JNICALL
Java_com_verylink_sdk_VeryLink_nativeSessionState(JNIEnv *env, jclass cls, jlong sh) {
    (void)env; (void)cls;
    if (sh == 0) return (jint)VLINK_CLOSED;
    return (jint)vlink_session_get_state((vlink_session *)(uintptr_t)sh);
}

JNIEXPORT jint JNICALL
Java_com_verylink_sdk_VeryLink_nativeSessionCaps(JNIEnv *env, jclass cls, jlong sh) {
    (void)env; (void)cls;
    if (sh == 0) return 0;
    return (jint)vlink_session_negotiated_caps((const vlink_session *)(uintptr_t)sh);
}

JNIEXPORT jboolean JNICALL
Java_com_verylink_sdk_VeryLink_nativeSessionPeerDraining(JNIEnv *env, jclass cls, jlong sh) {
    (void)env; (void)cls;
    if (sh == 0) return JNI_FALSE;
    return vlink_session_peer_draining((const vlink_session *)(uintptr_t)sh) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jint JNICALL
Java_com_verylink_sdk_VeryLink_nativeSendCommand(JNIEnv *env, jclass cls, jlong sh,
                                                 jint msgType, jbyteArray jData) {
    (void)cls;
    if (sh == 0 || msgType < 0 || msgType > 255 || is_reserved_msg_type((uint8_t)msgType))
        return (jint)VLINK_E_INVALID_ARGUMENT;
    vlink_session *s = (vlink_session *)(uintptr_t)sh;
    (void)vlink_session_enable_messages(s);
    jsize len = jData ? (*env)->GetArrayLength(env, jData) : 0;
    jbyte *bytes = (len > 0) ? (*env)->GetByteArrayElements(env, jData, NULL) : NULL;
    if (len > 0 && !bytes) return (jint)VLINK_E_NO_MEMORY;
    vlink_result rc = vlink_session_send_message_ex(s, (uint8_t)msgType, bytes, (size_t)len);
    if (bytes) (*env)->ReleaseByteArrayElements(env, jData, bytes, JNI_ABORT);
    return (jint)rc;
}

JNIEXPORT jint JNICALL
Java_com_verylink_sdk_VeryLink_nativeSendFast(JNIEnv *env, jclass cls, jlong sh,
                                              jint lane, jbyteArray jData,
                                              jint coalesceKey, jint ttlMs) {
    (void)cls;
    if (sh == 0 || !jData) return (jint)VLINK_E_INVALID_ARGUMENT;
    uint8_t vl = (lane == 1) ? VLINK_LANE_T : VLINK_LANE_R;
    jsize len = (*env)->GetArrayLength(env, jData);
    if (len <= 0) return (jint)VLINK_E_INVALID_ARGUMENT;
    jbyte *bytes = (*env)->GetByteArrayElements(env, jData, NULL);
    if (!bytes) return (jint)VLINK_E_NO_MEMORY;
    const char *err = vlink_session_send_datagram((vlink_session *)(uintptr_t)sh, vl,
                                                  (uint64_t)(uint32_t)coalesceKey,
                                                  ttlMs > 0 ? (uint32_t)ttlMs : 0u,
                                                  bytes, (size_t)len);
    (*env)->ReleaseByteArrayElements(env, jData, bytes, JNI_ABORT);
    return err ? (jint)vlink_result_from_reason(err) : (jint)VLINK_OK;
}

JNIEXPORT jlong JNICALL
Java_com_verylink_sdk_VeryLink_nativeStreamOpen(JNIEnv *env, jclass cls, jlong sh, jstring jSvc) {
    (void)cls;
    if (sh == 0 || !jSvc) return 0;
    const char *svc = (*env)->GetStringUTFChars(env, jSvc, NULL);
    if (!svc) return 0;
    vlink_stream *st = NULL;
    const char *err = vlink_stream_open((vlink_session *)(uintptr_t)sh, svc, &st);
    (*env)->ReleaseStringUTFChars(env, jSvc, svc);
    return (!err && st) ? (jlong)(uintptr_t)st : 0;
}

JNIEXPORT jint JNICALL
Java_com_verylink_sdk_VeryLink_nativeStreamWrite(JNIEnv *env, jclass cls, jlong sth, jbyteArray jData) {
    (void)cls;
    if (sth == 0 || !jData) return (jint)VLINK_E_INVALID_ARGUMENT;
    jsize len = (*env)->GetArrayLength(env, jData);
    if (len <= 0) return 0;
    jbyte *bytes = (*env)->GetByteArrayElements(env, jData, NULL);
    if (!bytes) return (jint)VLINK_E_NO_MEMORY;
    const char *err = vlink_stream_write((vlink_stream *)(uintptr_t)sth, bytes, (size_t)len);
    (*env)->ReleaseByteArrayElements(env, jData, bytes, JNI_ABORT);
    return err ? (jint)vlink_result_from_reason(err) : (jint)VLINK_OK;
}

JNIEXPORT jint JNICALL
Java_com_verylink_sdk_VeryLink_nativeStreamRead(JNIEnv *env, jclass cls, jlong sth, jbyteArray jOut) {
    (void)cls;
    if (sth == 0 || !jOut) return -1;
    jsize cap = (*env)->GetArrayLength(env, jOut);
    if (cap <= 0) return 0;
    jbyte *buf = (*env)->GetByteArrayElements(env, jOut, NULL);
    if (!buf) return -1;
    size_t n = vlink_stream_read((vlink_stream *)(uintptr_t)sth, buf, (size_t)cap);
    (*env)->ReleaseByteArrayElements(env, jOut, buf, 0);
    return (jint)n;
}

JNIEXPORT void JNICALL
Java_com_verylink_sdk_VeryLink_nativeStreamSetPriority(JNIEnv *env, jclass cls, jlong sth, jint weight) {
    (void)env; (void)cls;
    if (sth == 0) return;
    if (weight < 1) weight = 1;
    if (weight > 8) weight = 8;
    vlink_stream_set_priority((vlink_stream *)(uintptr_t)sth, (uint8_t)weight);
}

JNIEXPORT void JNICALL
Java_com_verylink_sdk_VeryLink_nativeStreamAbort(JNIEnv *env, jclass cls, jlong sth) {
    (void)env; (void)cls;
    if (sth != 0) vlink_stream_abort((vlink_stream *)(uintptr_t)sth);
}

JNIEXPORT void JNICALL
Java_com_verylink_sdk_VeryLink_nativeStreamClose(JNIEnv *env, jclass cls, jlong sth) {
    (void)env; (void)cls;
    if (sth != 0) (void)vlink_stream_close((vlink_stream *)(uintptr_t)sth);
}

/* ---- Local Dual-Port QoS Forwarder Parity (VeryPassBridge) ---- */

JNIEXPORT jlong JNICALL
Java_com_verylink_sdk_VeryLink_nativeForwarderStart(JNIEnv *env, jclass cls,
                                                    jstring jHome, jstring jHost, jint port,
                                                    jstring jGwId, jstring jSvc,
                                                    jint localPort, jint maxStreams, jint bulkMaxStreams) {
    (void)cls;
    if (!jHome || !jHost || !jGwId || !jSvc || port <= 0 || port > 65535 ||
        localPort < 0 || localPort > 65535) return 0;
    const char *home = (*env)->GetStringUTFChars(env, jHome, NULL);
    if (!home) return 0;
    const char *host = (*env)->GetStringUTFChars(env, jHost, NULL);
    if (!host) { (*env)->ReleaseStringUTFChars(env, jHome, home); return 0; }
    const char *gwid = (*env)->GetStringUTFChars(env, jGwId, NULL);
    if (!gwid) {
        (*env)->ReleaseStringUTFChars(env, jHost, host);
        (*env)->ReleaseStringUTFChars(env, jHome, home);
        return 0;
    }
    const char *svc = (*env)->GetStringUTFChars(env, jSvc, NULL);
    if (!svc) {
        (*env)->ReleaseStringUTFChars(env, jGwId, gwid);
        (*env)->ReleaseStringUTFChars(env, jHost, host);
        (*env)->ReleaseStringUTFChars(env, jHome, home);
        return 0;
    }
    vp_forwarder *fwd = NULL;
    uint16_t bound = 0;
    int rc = vp_forwarder_start(home, host, (uint16_t)port, gwid, svc,
                                (uint16_t)localPort, &fwd, &bound);
    (*env)->ReleaseStringUTFChars(env, jSvc, svc);
    (*env)->ReleaseStringUTFChars(env, jGwId, gwid);
    (*env)->ReleaseStringUTFChars(env, jHost, host);
    (*env)->ReleaseStringUTFChars(env, jHome, home);
    if (rc != VP_OK || !fwd) return 0;
    if (maxStreams > 0) vp_forwarder_set_max_streams(fwd, (int)maxStreams);
    if (bulkMaxStreams > 0) vp_forwarder_set_bulk_max_streams(fwd, (int)bulkMaxStreams);
    return (jlong)(uintptr_t)fwd;
}

JNIEXPORT jlong JNICALL
Java_com_verylink_sdk_VeryLink_nativeForwarderStartViaRelay(JNIEnv *env, jclass cls,
                                                            jstring jHome, jstring jRelayHost, jint relayPort,
                                                            jstring jRelayId, jstring jGwId,
                                                            jstring jEntryRoute, jstring jSvc,
                                                            jint localPort, jint maxStreams, jint bulkMaxStreams) {
    (void)cls;
    if (!jHome || !jRelayHost || !jRelayId || !jGwId || !jEntryRoute || !jSvc ||
        relayPort <= 0 || relayPort > 65535 || localPort < 0 || localPort > 65535)
        return 0;
    const char *home = (*env)->GetStringUTFChars(env, jHome, NULL);
    if (!home) return 0;
    const char *rhost = (*env)->GetStringUTFChars(env, jRelayHost, NULL);
    if (!rhost) { (*env)->ReleaseStringUTFChars(env, jHome, home); return 0; }
    const char *rid = (*env)->GetStringUTFChars(env, jRelayId, NULL);
    if (!rid) {
        (*env)->ReleaseStringUTFChars(env, jRelayHost, rhost);
        (*env)->ReleaseStringUTFChars(env, jHome, home);
        return 0;
    }
    const char *gwid = (*env)->GetStringUTFChars(env, jGwId, NULL);
    if (!gwid) {
        (*env)->ReleaseStringUTFChars(env, jRelayId, rid);
        (*env)->ReleaseStringUTFChars(env, jRelayHost, rhost);
        (*env)->ReleaseStringUTFChars(env, jHome, home);
        return 0;
    }
    const char *route = (*env)->GetStringUTFChars(env, jEntryRoute, NULL);
    if (!route) {
        (*env)->ReleaseStringUTFChars(env, jGwId, gwid);
        (*env)->ReleaseStringUTFChars(env, jRelayId, rid);
        (*env)->ReleaseStringUTFChars(env, jRelayHost, rhost);
        (*env)->ReleaseStringUTFChars(env, jHome, home);
        return 0;
    }
    const char *svc = (*env)->GetStringUTFChars(env, jSvc, NULL);
    if (!svc) {
        (*env)->ReleaseStringUTFChars(env, jEntryRoute, route);
        (*env)->ReleaseStringUTFChars(env, jGwId, gwid);
        (*env)->ReleaseStringUTFChars(env, jRelayId, rid);
        (*env)->ReleaseStringUTFChars(env, jRelayHost, rhost);
        (*env)->ReleaseStringUTFChars(env, jHome, home);
        return 0;
    }
    vp_forwarder *fwd = NULL;
    uint16_t bound = 0;
    int rc = vp_forwarder_start_via_relay(home, rhost, (uint16_t)relayPort, rid, gwid, route, svc,
                                          (uint16_t)localPort, &fwd, &bound);
    (*env)->ReleaseStringUTFChars(env, jSvc, svc);
    (*env)->ReleaseStringUTFChars(env, jEntryRoute, route);
    (*env)->ReleaseStringUTFChars(env, jGwId, gwid);
    (*env)->ReleaseStringUTFChars(env, jRelayId, rid);
    (*env)->ReleaseStringUTFChars(env, jRelayHost, rhost);
    (*env)->ReleaseStringUTFChars(env, jHome, home);
    if (rc != VP_OK || !fwd) return 0;
    if (maxStreams > 0) vp_forwarder_set_max_streams(fwd, (int)maxStreams);
    if (bulkMaxStreams > 0) vp_forwarder_set_bulk_max_streams(fwd, (int)bulkMaxStreams);
    return (jlong)(uintptr_t)fwd;
}

JNIEXPORT jint JNICALL
Java_com_verylink_sdk_VeryLink_nativeForwarderBoundPort(JNIEnv *env, jclass cls, jlong fh) {
    (void)env; (void)cls;
    return fh ? (jint)vp_forwarder_port((const vp_forwarder *)(uintptr_t)fh) : 0;
}

JNIEXPORT jint JNICALL
Java_com_verylink_sdk_VeryLink_nativeForwarderBulkPort(JNIEnv *env, jclass cls, jlong fh) {
    (void)env; (void)cls;
    return fh ? (jint)vp_forwarder_bulk_port((const vp_forwarder *)(uintptr_t)fh) : 0;
}

JNIEXPORT void JNICALL
Java_com_verylink_sdk_VeryLink_nativeForwarderNotifyNetwork(JNIEnv *env, jclass cls, jlong fh, jboolean force) {
    (void)env; (void)cls;
    if (fh) vp_forwarder_notify_network_change((vp_forwarder *)(uintptr_t)fh, force ? 1 : 0);
}

JNIEXPORT void JNICALL
Java_com_verylink_sdk_VeryLink_nativeForwarderStop(JNIEnv *env, jclass cls, jlong fh) {
    (void)env; (void)cls;
    if (fh) vp_forwarder_stop((vp_forwarder *)(uintptr_t)fh);
}

/* ---- Control-Plane Admin Command & Device Enroll Parity ---- */

JNIEXPORT jstring JNICALL
Java_com_verylink_sdk_VeryLink_nativeAdminCommand(JNIEnv *env, jclass cls,
                                                  jstring jHome, jstring jHost, jint port,
                                                  jstring jGwId, jstring jCmd) {
    (void)cls;
    if (!jHome || !jHost || !jGwId || !jCmd || port <= 0 || port > 65535) return NULL;
    const char *home = (*env)->GetStringUTFChars(env, jHome, NULL);
    if (!home) return NULL;
    const char *host = (*env)->GetStringUTFChars(env, jHost, NULL);
    if (!host) { (*env)->ReleaseStringUTFChars(env, jHome, home); return NULL; }
    const char *gwid = (*env)->GetStringUTFChars(env, jGwId, NULL);
    if (!gwid) {
        (*env)->ReleaseStringUTFChars(env, jHost, host);
        (*env)->ReleaseStringUTFChars(env, jHome, home);
        return NULL;
    }
    const char *cmd = (*env)->GetStringUTFChars(env, jCmd, NULL);
    if (!cmd) {
        (*env)->ReleaseStringUTFChars(env, jGwId, gwid);
        (*env)->ReleaseStringUTFChars(env, jHost, host);
        (*env)->ReleaseStringUTFChars(env, jHome, home);
        return NULL;
    }
    char reply[1024] = {0};
    int rc = vp_admin_command(home, host, (uint16_t)port, gwid, cmd, reply, sizeof reply);
    (*env)->ReleaseStringUTFChars(env, jCmd, cmd);
    (*env)->ReleaseStringUTFChars(env, jGwId, gwid);
    (*env)->ReleaseStringUTFChars(env, jHost, host);
    (*env)->ReleaseStringUTFChars(env, jHome, home);
    jstring out = (rc == VP_OK) ? (*env)->NewStringUTF(env, reply) : NULL;
    volatile char *vp = reply;
    for (size_t i = 0; i < sizeof reply; ++i) vp[i] = 0;
    return out;
}

JNIEXPORT jstring JNICALL
Java_com_verylink_sdk_VeryLink_nativeEnroll(JNIEnv *env, jclass cls,
                                            jstring jHome, jstring jHost, jint port,
                                            jstring jGwId, jstring jSvc,
                                            jstring jTicket, jstring jPair) {
    (void)cls;
    if (!jHome || !jHost || !jGwId || !jSvc || !jTicket || !jPair || port <= 0 || port > 65535) return NULL;
    const char *home = (*env)->GetStringUTFChars(env, jHome, NULL);
    if (!home) return NULL;
    const char *host = (*env)->GetStringUTFChars(env, jHost, NULL);
    if (!host) { (*env)->ReleaseStringUTFChars(env, jHome, home); return NULL; }
    const char *gwid = (*env)->GetStringUTFChars(env, jGwId, NULL);
    if (!gwid) { (*env)->ReleaseStringUTFChars(env, jHost, host); (*env)->ReleaseStringUTFChars(env, jHome, home); return NULL; }
    const char *svc = (*env)->GetStringUTFChars(env, jSvc, NULL);
    if (!svc) { (*env)->ReleaseStringUTFChars(env, jGwId, gwid); (*env)->ReleaseStringUTFChars(env, jHost, host); (*env)->ReleaseStringUTFChars(env, jHome, home); return NULL; }
    const char *ticket = (*env)->GetStringUTFChars(env, jTicket, NULL);
    if (!ticket) { (*env)->ReleaseStringUTFChars(env, jSvc, svc); (*env)->ReleaseStringUTFChars(env, jGwId, gwid); (*env)->ReleaseStringUTFChars(env, jHost, host); (*env)->ReleaseStringUTFChars(env, jHome, home); return NULL; }
    const char *pair = (*env)->GetStringUTFChars(env, jPair, NULL);
    if (!pair) { (*env)->ReleaseStringUTFChars(env, jTicket, ticket); (*env)->ReleaseStringUTFChars(env, jSvc, svc); (*env)->ReleaseStringUTFChars(env, jGwId, gwid); (*env)->ReleaseStringUTFChars(env, jHost, host); (*env)->ReleaseStringUTFChars(env, jHome, home); return NULL; }

    char dev[65] = {0};
    int rc = vp_enroll(home, host, (uint16_t)port, gwid, svc, ticket, pair, dev);
    (*env)->ReleaseStringUTFChars(env, jPair, pair);
    (*env)->ReleaseStringUTFChars(env, jTicket, ticket);
    (*env)->ReleaseStringUTFChars(env, jSvc, svc);
    (*env)->ReleaseStringUTFChars(env, jGwId, gwid);
    (*env)->ReleaseStringUTFChars(env, jHost, host);
    (*env)->ReleaseStringUTFChars(env, jHome, home);
    return (rc == VP_OK || rc == VP_ALREADY_AUTHORIZED || rc == VP_ENROLLED_UNAVAILABLE)
         ? (*env)->NewStringUTF(env, dev) : NULL;
}
