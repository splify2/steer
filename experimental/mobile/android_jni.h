/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef STEER_ANDROID_JNI_H
#define STEER_ANDROID_JNI_H
#include "android_channel.h"
#include <jni.h>
struct steer_android_jni;
/* Binding owns a strong reference to an object exposing boolean protect(int).
 * Call on a Java thread. The app owns the original packet descriptor. */
struct steer_android_jni *steer_android_bind(JNIEnv *,jobject,int);
struct steer_android_channel *steer_android_bound_channel(struct steer_android_jni *);
/* After revocation, provider return and joined. Serialized against revoke. */
int steer_android_unbind(JNIEnv *,struct steer_android_jni *);
#endif
