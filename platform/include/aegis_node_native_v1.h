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
/* Synchronous host callback returns exact written length (negative denies),
 * unlike the crypto-only callback above. 1/2/3 key, 7 clock LE64,
 * 8 existing sealed node record, 9 pinned status response. No callback
 * retained after open. Request contains owner-pinned IDs and private paths,
 * never bearer bytes. Open returns an owned opaque session, NULL on denial.
 * Read is an exact CPU opportunity observation, not a claim. Serialize use;
 * close a live pointer exactly once. */
typedef int32_t (*aegis_node_host_callback_v1)(void *,uint32_t,const uint8_t *,size_t,uint8_t *,size_t);
/* Explicit existing-record import: native key and live status validation
 * precede op 6 (add-only record publication, capacity zero). No enrollment
 * or mutation at the Hub; record bytes are private in-process input. */
int32_t aegis_node_macos_record_import_v1(void *,aegis_node_host_callback_v1,const uint8_t *,size_t,const uint8_t *,size_t);
/* Explicit owner-run installer: 35 exact policy confirmation, 36 add-only
 * policy, 37 both slots absent, 38 effective uid LE32. 0 both records
 * added, 2 partial publication, -1 denial. No fallback or rollback. */
int32_t aegis_node_macos_install_v1(void *,aegis_node_host_callback_v1,const uint8_t *,size_t);
void *aegis_node_macos_session_open_v1(void *,aegis_node_host_callback_v1,const uint8_t *,size_t);
int32_t aegis_node_macos_session_read_v1(void *,const uint8_t *,size_t,uint64_t);
/* Advisory existing-ledger preflight only. -1 denies; 1 unresolved worker,
 * 2 held claim, 3 return recovery, 4 capacity unavailable, 5 allocation
 * eligible for further live observation. No execution permission. */
int32_t aegis_node_macos_session_preflight_v1(void *,void *,aegis_node_host_callback_v1,const uint8_t *,size_t);
/* Explicit historical receipt recovery, no Worker or diagnostic. 1 positive
 * return, 2 recovery blocked, 3 claim unknown, 4 original lease expired,
 * 5 return unknown, 9 original claim still held, 10 nothing pending,
 * -1 denied. None authorize execution. */
int32_t aegis_node_macos_session_recover_v1(void *,void *,aegis_node_host_callback_v1,const uint8_t *,size_t);
void aegis_node_macos_session_close_v1(void *);
/* Trusted installer execution only. 30 protected consent, 31 live safety,
 * 32 measured OS observation, 33 independently authorized local grant,
 * 34 separate diagnostic approval. No callback retained. Qualify reserves
 * the one-shot diagnostic before worker proof, NULL denies. Run returns
 * 0 submitted for review, 1 historical receipt, 2..8 recovery/stop/unknown,
 * -1 denied. All handles exclusive; owner stop must be independently live.
 * Pause invalidates qualification; close once after active call ends. */
void *aegis_node_macos_terminal_qualify_v1(void *,void *,aegis_node_host_callback_v1,const uint8_t *,size_t);
int32_t aegis_node_macos_terminal_run_v1(void *,void *,void *,aegis_node_host_callback_v1,const uint8_t *,size_t);
void aegis_node_macos_terminal_pause_v1(void *);
void aegis_node_macos_terminal_close_v1(void *);
#ifdef __cplusplus
}
#endif
#endif
