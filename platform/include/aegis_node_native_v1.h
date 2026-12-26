#ifndef AEGIS_NODE_NATIVE_V1_H
#define AEGIS_NODE_NATIVE_V1_H
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Synchronous trusted host callback. op 1: public key (32 bytes, empty input);
 * op 2: SHA256 (32 bytes); op 3: Ed25519 signature (64 bytes).
 * Return 0 only after writing the exact output. No private key export. */
typedef int32_t (*aegis_node_crypto_callback_v1)(void *,uint32_t,const uint8_t *,size_t,uint8_t *,size_t);
/* platform 1 macOS, 2 Android. Request is UTF8 JSON, 1..4096 bytes.
 * out must be 512 bytes. Returns positive JSON length or -1, no NUL.
 * Buffers are caller-owned and nonoverlapping. Callback/context live until
 * return, no exceptions/unwind or concurrent key rotation. No network I/O. */
int32_t aegis_node_native_enrollment_proof_v1(uint32_t,void *,aegis_node_crypto_callback_v1,const uint8_t *,size_t,uint8_t *,size_t);
/* Same synchronous contract as enrollment. JSON fields: origin,
 * code_sha256_hex, expected_public_key_b64, issued_at_ms. No raw code.
 * Returns public proof only, not an exchange or authorization. */
int32_t aegis_node_native_device_exchange_proof_v1(uint32_t,void *,aegis_node_crypto_callback_v1,const uint8_t *,size_t,uint8_t *,size_t);
/* macOS in-process read-only OS observation. Flags 1=execution, 2=priority,
 * 4=power/thermal/memory policy, 8=stop clear. Zero denies; nonzero is
 * measured idle CPU microseconds only, not worker proof or permission. */
uint64_t aegis_node_macos_observation_v1(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint32_t,uint64_t);
#ifdef __cplusplus
}
#endif
#endif
