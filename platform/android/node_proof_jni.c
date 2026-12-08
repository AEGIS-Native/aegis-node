#include <jni.h>
#include <stdint.h>
#include <string.h>
#include "../include/aegis_node_native_v1.h"

struct context { JNIEnv *env; jobject key; jmethodID public_key, hash, sign; };
static int32_t crypto(void *opaque,uint32_t op,const uint8_t *in,size_t n,uint8_t *out,size_t cap){
    struct context *c=opaque; JNIEnv *e=c->env;
    jbyteArray arg=NULL, result=NULL; int32_t rc=-1;
    if(n>4096||(*e)->ExceptionCheck(e))return -1;
    if(op==1&&n==0&&cap==32){
        result=(jbyteArray)(*e)->CallObjectMethod(e,c->key,c->public_key);
    }else if((op==2||op==3)&&n>0&&cap==(op==2?32u:64u)){
        arg=(*e)->NewByteArray(e,(jsize)n);
        if(!arg||(*e)->ExceptionCheck(e))goto done;
        (*e)->SetByteArrayRegion(e,arg,0,(jsize)n,(const jbyte*)in);
        if((*e)->ExceptionCheck(e))goto done;
        result=(jbyteArray)(*e)->CallObjectMethod(e,c->key,op==2?c->hash:c->sign,arg);
    }else goto done;
    if(!result||(*e)->ExceptionCheck(e))goto done;
    if((*e)->GetArrayLength(e,result)!=(jsize)cap)goto done;
    (*e)->GetByteArrayRegion(e,result,0,(jsize)cap,(jbyte*)out);
    if(!(*e)->ExceptionCheck(e))rc=0;
done:
    if(result)(*e)->DeleteLocalRef(e,result);
    if(arg)(*e)->DeleteLocalRef(e,arg);
    /* Leave pending exception to the original Java caller, never unwind Rust. */
    return rc;
}
static jbyteArray proof_impl(JNIEnv *e,jobject key,jbyteArray request,int exchange){
    if(!key||!request)return NULL;
    jsize n=(*e)->GetArrayLength(e,request);
    if(n<1||n>4096)return NULL;
    jclass cls=(*e)->GetObjectClass(e,key);
    if(!cls)return NULL;
    struct context c={.env=e,.key=key};
    c.public_key=(*e)->GetMethodID(e,cls,"publicKey","()[B");
    if(!c.public_key||(*e)->ExceptionCheck(e))goto failed;
    c.hash=(*e)->GetMethodID(e,cls,"sha256","([B)[B");
    if(!c.hash||(*e)->ExceptionCheck(e))goto failed;
    c.sign=(*e)->GetMethodID(e,cls,"signEd25519","([B)[B");
    if(!c.sign||(*e)->ExceptionCheck(e))goto failed;
    uint8_t input[4096],out[512];
    (*e)->GetByteArrayRegion(e,request,0,n,(jbyte*)input);
    if((*e)->ExceptionCheck(e))goto failed;
    int32_t size=exchange ? aegis_node_native_device_exchange_proof_v1(2,&c,crypto,input,(size_t)n,out,sizeof out) : aegis_node_native_enrollment_proof_v1(2,&c,crypto,input,(size_t)n,out,sizeof out);
    /* Do not log input or result. */
    memset(input,0,sizeof input);
    if(size<=0||size>512||(*e)->ExceptionCheck(e))goto failed;
    jbyteArray answer=(*e)->NewByteArray(e,size);
    if(answer&&!(*e)->ExceptionCheck(e))(*e)->SetByteArrayRegion(e,answer,0,size,(const jbyte*)out);
    (*e)->DeleteLocalRef(e,cls);
    return answer;
failed:
    (*e)->DeleteLocalRef(e,cls);
    return NULL;
}
JNIEXPORT jbyteArray JNICALL Java_aegis_node_platform_AndroidProofBridge_proof(
    JNIEnv *e,jobject self,jobject key,jbyteArray request){
    (void)self;return proof_impl(e,key,request,0);
}
JNIEXPORT jbyteArray JNICALL Java_aegis_node_platform_AndroidProofBridge_exchangeProof(
    JNIEnv *e,jobject self,jobject key,jbyteArray request){
    (void)self;return proof_impl(e,key,request,1);
}
