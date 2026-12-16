/* SPDX-License-Identifier: GPL-3.0-only */
#include "android_jni.h"
#include <stdlib.h>

struct steer_android_jni {
    JavaVM *vm;
    jobject service;
    jmethodID protect;
    struct steer_android_channel *channel;
};

static int protect_socket(void *user,int fd) {
    struct steer_android_jni *binding=user;
    JavaVM *vm=binding->vm;
    JNIEnv *env=NULL;
    jint result=(*vm)->GetEnv(vm,(void **)&env,JNI_VERSION_1_6);
    if (result==JNI_EDETACHED) {
#ifdef __ANDROID__
        if ((*vm)->AttachCurrentThread(vm,&env,NULL)!=JNI_OK) return 0;
#else
        if ((*vm)->AttachCurrentThread(vm,(void **)&env,NULL)!=JNI_OK) return 0;
#endif
    } else if (result!=JNI_OK || (*env)->ExceptionCheck(env)) return 0;
    jboolean ok=(*env)->CallBooleanMethod(env,binding->service,binding->protect,(jint)fd);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        ok=JNI_FALSE;
    }
    if (result==JNI_EDETACHED && (*vm)->DetachCurrentThread(vm)!=JNI_OK) return 0;
    return ok==JNI_TRUE;
}

struct steer_android_jni *steer_android_bind(JNIEnv *env,jobject service,int fd) {
    if (!env || !service || fd<0 || (*env)->ExceptionCheck(env)) return NULL;
    jclass type=(*env)->GetObjectClass(env,service);
    if (!type) return NULL;
    jmethodID method=(*env)->GetMethodID(env,type,"protect","(I)Z");
    (*env)->DeleteLocalRef(env,type);
    if (!method) return NULL;
    struct steer_android_jni *b=calloc(1,sizeof *b);
    if (!b) return NULL;
    b->protect=method;
    if ((*env)->GetJavaVM(env,&b->vm)!=JNI_OK || !(b->service=(*env)->NewGlobalRef(env,service))) {
        free(b);
        return NULL;
    }
    b->channel=steer_android_create(fd,protect_socket,b);
    if (!b->channel) {
        (*env)->DeleteGlobalRef(env,b->service);
        free(b);
        return NULL;
    }
    return b;
}

struct steer_android_channel *steer_android_bound_channel(struct steer_android_jni *b) {
    return b ? b->channel : NULL;
}

int steer_android_unbind(JNIEnv *env,struct steer_android_jni *b) {
    JavaVM *vm=NULL;
    if (!b || !env || (*env)->GetJavaVM(env,&vm)!=JNI_OK || vm!=b->vm ||
        steer_android_destroy(b->channel)) return -1;
    (*env)->DeleteGlobalRef(env,b->service);
    free(b);
    return 0;
}
