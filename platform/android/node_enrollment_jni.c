#include <jni.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
typedef int32_t (*enroll_callback)(void*,uint32_t,const uint8_t*,size_t,uint8_t*,size_t);
extern int32_t aegis_node_android_enroll_v1(void*,enroll_callback,const uint8_t*,size_t);
extern int32_t aegis_node_android_recover_v1(void*,enroll_callback,const uint8_t*,size_t);
extern int32_t aegis_node_android_background_turn_v1(void*,enroll_callback,const uint8_t*,size_t);
extern int32_t aegis_node_android_compare_v1(void*,enroll_callback,const uint8_t*,size_t);
extern int32_t aegis_node_android_archive_failed_marker_v1(const uint8_t*,size_t,const uint8_t*,size_t,uint64_t);
JNIEXPORT jint JNICALL Java_aegis_node_platform_AndroidEnrollmentVault_archiveFailedMarker(
    JNIEnv *e,jobject self,jbyteArray path,jbyteArray node,jlong now){
    (void)self;
    if(!path||!node||now<=0)return -10;
    jsize n=(*e)->GetArrayLength(e,path),m=(*e)->GetArrayLength(e,node);
    if(n<1||n>4096||m!=20)return -10;
    uint8_t p[4096],id[20];
    (*e)->GetByteArrayRegion(e,path,0,n,(jbyte*)p);
    (*e)->GetByteArrayRegion(e,node,0,m,(jbyte*)id);
    if((*e)->ExceptionCheck(e))return -10;
    jint rc=aegis_node_android_archive_failed_marker_v1(p,(size_t)n,id,(size_t)m,(uint64_t)now);
    memset(p,0,sizeof p);memset(id,0,sizeof id);return rc;
}
extern int32_t aegis_node_android_update_v1(const uint8_t*,size_t,uint8_t*,size_t);
/* The rules of an update: one question in JSON, one answer in JSON; NULL when there is none. Nothing secret passes here. */
JNIEXPORT jbyteArray JNICALL Java_aegis_node_platform_UpdateRules_call(JNIEnv *e,jobject self,jbyteArray question){
    (void)self;
    enum {QUESTION=262144,ANSWER=131072};
    if(!question)return NULL;
    jsize n=(*e)->GetArrayLength(e,question);
    if(n<1||n>QUESTION)return NULL;
    uint8_t *q=malloc((size_t)n),*a=malloc(ANSWER);jbyteArray out=NULL;
    if(q&&a){
        (*e)->GetByteArrayRegion(e,question,0,n,(jbyte*)q);
        int32_t m=(*e)->ExceptionCheck(e)?-1:aegis_node_android_update_v1(q,(size_t)n,a,ANSWER);
        if(m>0&&m<=ANSWER&&(out=(*e)->NewByteArray(e,m)))(*e)->SetByteArrayRegion(e,out,0,m,(const jbyte*)a);
    }
    free(q);free(a);return out;
}
struct host { JNIEnv *env; jobject object; jmethodID op; int background; };
static int32_t dispatch(void *opaque,uint32_t op,const uint8_t *input,size_t len,uint8_t *out,size_t cap){
    struct host *h=opaque; JNIEnv *e=h->env;
    if(len>16416||cap>16384||(*e)->ExceptionCheck(e))return -1;
    jbyteArray arg=(*e)->NewByteArray(e,(jsize)len), result=NULL;
    int32_t rc=-1;
    if(!arg||(*e)->ExceptionCheck(e))goto done;
    if(len)(*e)->SetByteArrayRegion(e,arg,0,(jsize)len,(const jbyte*)input);
    if((*e)->ExceptionCheck(e))goto done;
    result=(jbyteArray)(*e)->CallObjectMethod(e,h->object,h->op,(jint)op,arg);
    if(!result||(*e)->ExceptionCheck(e))goto done;
    jsize size=(*e)->GetArrayLength(e,result);
    if(size<0||(size_t)size>cap)goto done;
    if(size)(*e)->GetByteArrayRegion(e,result,0,size,(jbyte*)out);
    if(!(*e)->ExceptionCheck(e))rc=size;
done:
    /* Background callback failure must return to native for fail-closed cleanup. */
    if(h->background&&(*e)->ExceptionCheck(e)){(*e)->ExceptionClear(e);rc=-1;}
    if(result)(*e)->DeleteLocalRef(e,result);
    if(arg)(*e)->DeleteLocalRef(e,arg);
    return rc;
}
static jint invoke(JNIEnv *e,jobject self,jbyteArray request,int recovery){
    if(!request)return -1;
    jsize len=(*e)->GetArrayLength(e,request);
    if(len<1||len>4096)return -1;
    jclass cls=(*e)->GetObjectClass(e,self);
    if(!cls)return -1;
    struct host h={.env=e,.object=self,.op=(*e)->GetMethodID(e,cls,"operation","(I[B)[B"),.background=(recovery>=2)};
    (*e)->DeleteLocalRef(e,cls);
    if(!h.op||(*e)->ExceptionCheck(e))return -1;
    uint8_t data[4096];
    (*e)->GetByteArrayRegion(e,request,0,len,(jbyte*)data);
    if((*e)->ExceptionCheck(e))return -1;
    jint result=recovery==3?aegis_node_android_compare_v1(&h,dispatch,data,(size_t)len):
        recovery==2?aegis_node_android_background_turn_v1(&h,dispatch,data,(size_t)len):
        recovery?aegis_node_android_recover_v1(&h,dispatch,data,(size_t)len):
        aegis_node_android_enroll_v1(&h,dispatch,data,(size_t)len);
    memset(data,0,sizeof data);
    return result;
}
JNIEXPORT jint JNICALL Java_aegis_node_platform_AndroidEnrollmentHost_enroll(
    JNIEnv *e,jobject self,jbyteArray request){return invoke(e,self,request,0);}
JNIEXPORT jint JNICALL Java_aegis_node_platform_AndroidEnrollmentHost_recover(
    JNIEnv *e,jobject self,jbyteArray request){return invoke(e,self,request,1);}
JNIEXPORT jint JNICALL Java_aegis_node_platform_AndroidEnrollmentHost_backgroundTurn(
    JNIEnv *e,jobject self,jbyteArray request){return invoke(e,self,request,2);}
/* One child of COMPARE (node-compare-v1): the object answers operation() for as long as it lives. */
JNIEXPORT jint JNICALL Java_aegis_node_platform_CompareChild_run(
    JNIEnv *e,jobject self,jbyteArray request){return invoke(e,self,request,3);}
