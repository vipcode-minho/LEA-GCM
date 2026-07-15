#pragma once
#include <cstdlib>
#include <cstdio>
#include <cstdint>

#ifdef __cplusplus
extern "C"
{
#endif

	typedef struct
	{
		uint32_t *v;
		uint32_t *key;
		int test_flag;
		int reseed_counter;
		int reseed_time;
		int security_strength;
		int df_use;		// df use = 1 , df no use = 0
		int reseed_use; // reseed use = 1 , reseed no use = 0
	} kmu_drbg_state;

#define ROL(x, a) ((a == 0 || a == 32) ? x : ((x << a) ^ (x >> (32 - a))))
#define ROR(x, a) ((a == 0 || a == 32) ? x : ((x >> a) ^ (x << (32 - a))))

	// KEY_SIZE 세개(128, 192, 256) 중 하나 선택후 입력, 현재 128로 설정
	//=================================================================================================

#define KEY_SIZE 256

#if KEY_SIZE == 128
#define RK 24
#elif KEY_SIZE == 192
#define RK 28
#elif KEY_SIZE == 256
#define RK 32
#else
#error "Please enter a valid KEY_SIZE value."
#endif

#define lea_encryption(x, y, z) lea_encryption_(x, y, z, KEY_SIZE)
#define lea_key_schedule(x, y) lea_key_schedule_(x, y, KEY_SIZE)

	//=================================================================================================

#define BLOCK_BYTE_LEN 4
#define KEY_BYTE_LEN (KEY_SIZE / 32)
#define SEED_BYTE_LEN (KEY_BYTE_LEN + BLOCK_BYTE_LEN)
#define USE 1
#define NO_USE 0
#define RETURNED_NUMBER 3125
#define REQUESTED_NUMBER 1
#define RESEED_INTERVAL pow(2, 48)

	uint32_t endian_correction(uint32_t n);

	void lea_key_schedule_(uint32_t key[8], uint32_t r_key[RK][6], int key_size);
	void lea_encryption_(uint32_t plaintext[4], uint32_t r_key[RK][6], uint32_t ciphertext[4], int key_size);

#ifdef __cplusplus
}
#endif