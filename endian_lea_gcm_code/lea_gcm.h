#pragma once
#include <cstdlib>
#include <cstdio>
#include <cstdint>

#include "lea.h"

#ifdef __cplusplus
extern "C"
{
#endif

    // void get_iv(uint32_t* iv,int iv_size);
    // void get_key( uint32_t* key, int key_size);
    void generating_counter_blocks_0( uint32_t *counter_blocks, uint32_t pt_len );
    void generating_counter_blocks_1(uint32_t iv[3], uint32_t *counter_blocks, uint32_t pt_len);
    void generating_counter_blocks(uint32_t counter[BLOCK_BYTE_LEN], uint32_t pt_len, uint32_t *counter_blocks);
    void encrypting_counter_blocks_0(uint32_t *counter_blocks, uint32_t *encrypted_counter_blocks, uint32_t pt_len);
    void encryption_blocks( uint32_t* key, uint32_t* counter_blocks, uint32_t* encrypted_counter_blocks, uint32_t pt_len);
    void encryption_blocks_0(  uint32_t lea_r_key[32][6], uint32_t* counter_blocks, uint32_t* encrypted_counter_blocks, uint32_t pt_len);
    void encrypting_counter_blocks(uint32_t *counter_blocks, uint32_t key[KEY_BYTE_LEN], uint32_t *encrypted_counter_blocks, uint32_t pt_len);
    void generating_ciphertext(uint32_t *plaintext, uint32_t pt_len, uint32_t *ciphertext, uint32_t *encrypted_counter_blocks);
    void lea_gcm_enc(uint32_t IV[BLOCK_BYTE_LEN - 1], uint32_t key[KEY_BYTE_LEN], uint32_t *plaintext, uint32_t *Associated_data,
                     uint32_t pt_len, uint32_t A_len, uint32_t *ciphertext, uint32_t tag[BLOCK_BYTE_LEN], uint32_t *counter_blocks, uint32_t *encrypted_counter_blocks);
    void lea_gcm_dec(uint32_t IV[BLOCK_BYTE_LEN - 1], uint32_t key[KEY_BYTE_LEN], uint32_t *recoverd_plaintext, uint32_t *Associated_data,
                     uint32_t ct_len, uint32_t A_len, uint32_t *ciphertext, uint32_t tag[BLOCK_BYTE_LEN], uint32_t *counter_blocks, uint32_t *encrypted_counter_blocks);
    void lea_gcm_paddding(uint32_t iv[3],  uint32_t lea_r_key[32][6], uint32_t *Associated_data, uint32_t pt_len, uint32_t A_len, uint32_t *ciphertext, uint32_t tag[BLOCK_BYTE_LEN]);

#ifdef __cplusplus
}
#endif
