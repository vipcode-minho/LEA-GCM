// #include "converting.h"
// #include "logging.h"
// #include "file_handler.h"
// #include "datetime_handler.h"
// #include "thread_priority.h"

// #include "fmt/chrono.h"
// #include "fmt/format.h"
// #include "fmt/xchar.h"
// #include "fmt/ostream.h"
// #include "fmt/ranges.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cassert>

// using namespace logging;
// using namespace Camera;

#define MODULE_NAME L"LEA_GCM"
// #define MODULE_LOG_EN logging_enable::logging_off

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "lea_gcm.h"
#include "functions.h"
// #include "cipher_api.h"

	// pt_len은 plaintext의 비트수를 32로 나눈 값. plaintext의 비트수는 32의 배수

	void generating_counter_blocks_1(uint32_t iv[3], uint32_t *counter_blocks, uint32_t pt_len)
	{
		uint32_t ctr[BLOCK_BYTE_LEN];
		ctr[0]=iv[0];
		ctr[1]=iv[1];
		ctr[2]=iv[2];

		auto cnt=0;
		for (int i = 0; i < pt_len; i += BLOCK_BYTE_LEN)
		{
			counter_blocks[i] = ctr[0];
			counter_blocks[i + 1] = ctr[1];
			counter_blocks[i + 2] = ctr[2];
			counter_blocks[i + 3] = cnt++;

		}
		

	}


	void generating_counter_blocks_0(uint32_t *counter_blocks, uint32_t pt_len)
	{
		uint32_t ctr[BLOCK_BYTE_LEN];
		uint32_t iv[3];
		// get_iv(iv, 3);
		ctr[0]=iv[0];
		ctr[1]=iv[1];
		ctr[2]=iv[2];

		auto cnt=0;
		for (auto i = 0; i < pt_len; i += BLOCK_BYTE_LEN)
		{
			counter_blocks[i] = ctr[0];
			counter_blocks[i + 1] = ctr[1];
			counter_blocks[i + 2] = ctr[2];
			counter_blocks[i + 3] = cnt++;
		}
	}

	void generating_counter_blocks(uint32_t counter[BLOCK_BYTE_LEN], uint32_t pt_len, uint32_t *counter_blocks)
	{

		for (int i = 0; i < (pt_len / BLOCK_BYTE_LEN + 1); i++)
		{
			counter_blocks[BLOCK_BYTE_LEN * i] = counter[0];
			counter_blocks[BLOCK_BYTE_LEN * i + 1] = counter[1];
			counter_blocks[BLOCK_BYTE_LEN * i + 2] = counter[2];
			counter_blocks[BLOCK_BYTE_LEN * i + 3] = counter[3] + i;
		}
	}

	void encrypting_counter_blocks(uint32_t *counter_blocks, uint32_t key[KEY_BYTE_LEN], uint32_t *encrypted_counter_blocks, uint32_t pt_len)
	{

		uint32_t lea_r_key[32][6] = {
			0,
		};
		lea_key_schedule(key, lea_r_key);
		uint32_t temp_block_1[BLOCK_BYTE_LEN] = {
			0,
		};
		uint32_t temp_block_2[BLOCK_BYTE_LEN] = {
			0,
		};

		for (int i = 0; i < (pt_len / BLOCK_BYTE_LEN + 1); i++)
		{

			temp_block_1[0] = counter_blocks[BLOCK_BYTE_LEN * i];
			temp_block_1[1] = counter_blocks[BLOCK_BYTE_LEN * i + 1];
			temp_block_1[2] = counter_blocks[BLOCK_BYTE_LEN * i + 2];
			temp_block_1[3] = counter_blocks[BLOCK_BYTE_LEN * i + 3];

			lea_encryption(temp_block_1, lea_r_key, temp_block_2);

			encrypted_counter_blocks[BLOCK_BYTE_LEN * i] = temp_block_2[0];
			encrypted_counter_blocks[BLOCK_BYTE_LEN * i + 1] = temp_block_2[1];
			encrypted_counter_blocks[BLOCK_BYTE_LEN * i + 2] = temp_block_2[2];
			encrypted_counter_blocks[BLOCK_BYTE_LEN * i + 3] = temp_block_2[3];
		}
	}

	void encrypting_counter_blocks_0(uint32_t *counter_blocks, uint32_t *encrypted_counter_blocks, uint32_t pt_len)
	{
		uint32_t key[KEY_BYTE_LEN];
		// get_key(key,KEY_BYTE_LEN);


		uint32_t lea_r_key[32][6] = {
			0,
		};
		lea_key_schedule(key, lea_r_key);
		uint32_t temp_block_1[BLOCK_BYTE_LEN] = {
			0,
		};
		uint32_t temp_block_2[BLOCK_BYTE_LEN] = {
			0,
		};
		// logger::handle().write(MODULE_LOG_EN,logging_level::debug,MODULE_NAME,fmt::format(L"encrypting_counter_blocks_0: length={}",pt_len));
		for (int i = 0; i < pt_len ; i+=BLOCK_BYTE_LEN )
		{
			lea_encryption(&counter_blocks[i], lea_r_key, &encrypted_counter_blocks[i]);
		}
	}

	void encryption_blocks( uint32_t* key, uint32_t* counter_blocks, uint32_t* encrypted_counter_blocks, uint32_t pt_len)
	{
		uint32_t lea_r_key[32][6] = {
			0,
		};
		lea_key_schedule(key, lea_r_key);
		// logger::handle().write(MODULE_LOG_EN,logging_level::detail,MODULE_NAME,fmt::format(L"encryption_blocks: length={}",pt_len));
		for (int i = 0; i < pt_len ; i+=BLOCK_BYTE_LEN )
		{
			lea_encryption(&counter_blocks[i], lea_r_key, &encrypted_counter_blocks[i]);
		}
	}

	void encryption_blocks_0(  uint32_t lea_r_key[32][6], uint32_t* counter_blocks, uint32_t* encrypted_counter_blocks, uint32_t pt_len)
	{
		// logger::handle().write(MODULE_LOG_EN,logging_level::detail,MODULE_NAME,fmt::format(L"encryption_blocks_0: length={}",pt_len));
		for (int i = 0; i < pt_len ; i+=BLOCK_BYTE_LEN )
		{
			lea_encryption(&counter_blocks[i], lea_r_key, &encrypted_counter_blocks[i]);
		}
	}


	

	void generating_ciphertext(uint32_t *plaintext, uint32_t pt_len, uint32_t *ciphertext, uint32_t *encrypted_counter_blocks)
	{
		for (int i = 0; i < pt_len; i++)
		{
			ciphertext[i] = plaintext[i] ^ encrypted_counter_blocks[i];
		}
	}

	/* 아래 세개의 코드를 순차적으로 실행한것이 lea_ctr

	generating_counter_blocks(counter, pt_len,  counter_blocks);
	encrypting_counter_blocks(counter_blocks, key, encrypted_counter_blocks, pt_len);
	generating_ciphertext(plaintext, pt_len, ciphertext, encrypted_counter_blocks);

	*/

	// pt_len은 plaintext의 비트수를 32로 나눈 값. plaintext의 비트수는 32의 배수, pt_len와 A_len은 2^27 -1을 최대값으로 가짐.
	void lea_gcm_enc(uint32_t IV[BLOCK_BYTE_LEN - 1], uint32_t key[KEY_BYTE_LEN], uint32_t *plaintext, uint32_t *Associated_data, uint32_t pt_len, uint32_t A_len, uint32_t *ciphertext, uint32_t tag[BLOCK_BYTE_LEN], uint32_t *counter_blocks, uint32_t *encrypted_counter_blocks)
	{

		uint32_t J_0[BLOCK_BYTE_LEN] = {IV[0], IV[1], IV[2], 2};

		generating_counter_blocks(J_0, pt_len, counter_blocks);
		encrypting_counter_blocks(counter_blocks, key, encrypted_counter_blocks, pt_len);
		generating_ciphertext(plaintext, pt_len, ciphertext, encrypted_counter_blocks);

		uint32_t padded_ct_len = pt_len;
		if (pt_len % BLOCK_BYTE_LEN != 0)
			padded_ct_len = pt_len + (BLOCK_BYTE_LEN - pt_len % 4);
		uint32_t *padded_ciphertext = NULL;
		padded_ciphertext = (uint32_t *)calloc(padded_ct_len, sizeof(uint32_t));
		for (int i = 0; i < pt_len; i++)
			padded_ciphertext[i] = ciphertext[i];

		uint32_t padded_A_len = A_len;
		if (A_len % BLOCK_BYTE_LEN != 0)
			padded_A_len = A_len + (BLOCK_BYTE_LEN - A_len % 4);
		uint32_t *padded_Associated_data = NULL;
		padded_Associated_data = (uint32_t *)calloc(padded_A_len, sizeof(uint32_t));
		for (int i = 0; i < A_len; i++)
			padded_Associated_data[i] = Associated_data[i];

		uint32_t r_key[32][6] = {
			0,
		};
		lea_key_schedule(key, r_key);
		uint32_t H[4] = {0, 0, 0, 0};
		lea_encryption(H, r_key, H);

		uint32_t *msg = NULL;
		msg = (uint32_t *)calloc((padded_A_len + padded_ct_len + 4), sizeof(uint32_t));
		for (int i = 0; i < padded_A_len; i++)
			msg[i] = padded_Associated_data[i];
		for (int i = 0; i < padded_ct_len; i++)
			msg[padded_A_len + i] = padded_ciphertext[i];
		msg[padded_A_len + padded_ct_len] = 0;
		msg[padded_A_len + padded_ct_len + 1] = 32 * A_len;
		msg[padded_A_len + padded_ct_len + 2] = 0;
		msg[padded_A_len + padded_ct_len + 3] = 32 * pt_len;

		GHASH(msg, padded_A_len + padded_ct_len + 4, H, tag);

		uint32_t Y[BLOCK_BYTE_LEN] = {IV[0], IV[1], IV[2], 1};
		lea_encryption(Y, r_key, Y);

		tag[0] = tag[0] ^ Y[0];
		tag[1] = tag[1] ^ Y[1];
		tag[2] = tag[2] ^ Y[2];
		tag[3] = tag[3] ^ Y[3];

		free(padded_ciphertext);

		free(padded_Associated_data);
	}

	void lea_gcm_paddding(uint32_t iv[3],  uint32_t lea_r_key[32][6], uint32_t *Associated_data, uint32_t pt_len, uint32_t A_len, uint32_t *ciphertext, uint32_t tag[BLOCK_BYTE_LEN])
	{
		uint32_t padded_ct_len = pt_len;
		if (pt_len % BLOCK_BYTE_LEN != 0)
			padded_ct_len = pt_len + (BLOCK_BYTE_LEN - pt_len % 4);
		uint32_t *padded_ciphertext = NULL;
		padded_ciphertext = (uint32_t *)calloc(padded_ct_len, sizeof(uint32_t));
		for (int i = 0; i < pt_len; i++)
			padded_ciphertext[i] = ciphertext[i];

		uint32_t padded_A_len = A_len;
		if (A_len % BLOCK_BYTE_LEN != 0)
			padded_A_len = A_len + (BLOCK_BYTE_LEN - A_len % 4);
		uint32_t *padded_Associated_data = NULL;
		padded_Associated_data = (uint32_t *)calloc(padded_A_len, sizeof(uint32_t));
		for (int i = 0; i < A_len; i++)
			padded_Associated_data[i] = Associated_data[i];


		uint32_t H[4] = {0, 0, 0, 0};
		lea_encryption(H, lea_r_key, H);

		uint32_t *msg = NULL;
		msg = (uint32_t *)calloc((padded_A_len + padded_ct_len + 4), sizeof(uint32_t));
		for (int i = 0; i < padded_A_len; i++)
			msg[i] = padded_Associated_data[i];
		for (int i = 0; i < padded_ct_len; i++)
			msg[padded_A_len + i] = padded_ciphertext[i];
		msg[padded_A_len + padded_ct_len] = 0;
		msg[padded_A_len + padded_ct_len + 1] = 32 * A_len;
		msg[padded_A_len + padded_ct_len + 2] = 0;
		msg[padded_A_len + padded_ct_len + 3] = 32 * pt_len;

		GHASH(msg, padded_A_len + padded_ct_len + 4, H, tag);

		uint32_t Y[BLOCK_BYTE_LEN] = {iv[0], iv[1], iv[2], 1};
		lea_encryption(Y, lea_r_key, Y);

		tag[0] = tag[0] ^ Y[0];
		tag[1] = tag[1] ^ Y[1];
		tag[2] = tag[2] ^ Y[2];
		tag[3] = tag[3] ^ Y[3];

		free(padded_ciphertext);
		free(padded_Associated_data);
	}

	void lea_gcm_dec(uint32_t IV[BLOCK_BYTE_LEN - 1], uint32_t key[KEY_BYTE_LEN], uint32_t *recoverd_plaintext, uint32_t *Associated_data, uint32_t ct_len, uint32_t A_len, uint32_t *ciphertext, uint32_t tag[BLOCK_BYTE_LEN], uint32_t *counter_blocks, uint32_t *encrypted_counter_blocks)
	{

		uint32_t J_0[BLOCK_BYTE_LEN] = {IV[0], IV[1], IV[2], 2};

		generating_counter_blocks(J_0, ct_len, counter_blocks);
		encrypting_counter_blocks(counter_blocks, key, encrypted_counter_blocks, ct_len);
		generating_ciphertext(ciphertext, ct_len, recoverd_plaintext, encrypted_counter_blocks);

		uint32_t *regenerating_ciphertext = (uint32_t *)calloc(ct_len, sizeof(uint32_t));
		uint32_t regenerating_tag[4] = {0, 0, 0, 0};
		lea_gcm_enc(IV, key, recoverd_plaintext, Associated_data, ct_len, A_len, regenerating_ciphertext, regenerating_tag, counter_blocks, encrypted_counter_blocks);

		uint32_t flag = 1;

		for (int i = 0; i < 4; i++)
		{
			if (regenerating_tag[i] != tag[i])
			{
				flag = 0;
			}
		}

		if (flag == 1)
			printf("success!!");
		else
			printf("failed!!");

		free(regenerating_ciphertext);
	}

	// void get_iv(uint32_t *iv, int iv_size)
	// {
	
	// 	uint32_t temp[iv_size];
	// 	memset(temp, 0, sizeof(temp));
	// 	if (api_get_entropy_form_returnbits(temp,iv_size) < 0)
	// 	{

	// 		logger::handle().write(MODULE_LOG_EN,logging_level::error, MODULE_NAME, L"get_iv: Error");
	// 		return;
	// 	}
	// 	else
	// 	{
	// 		std::vector<uint32_t> v;
	// 		v.assign(temp, temp + iv_size);

	// 		logger::handle().write(MODULE_LOG_EN,logging_level::debug, MODULE_NAME, fmt::format(L"get_iv:{}", v));
	// 		memcpy((void *)iv, (void *)temp, sizeof(uint32_t) * iv_size);
	// 	}
	// 	return;
	// }

	// void get_key(uint32_t* key, int key_size)
	// {
	// 	uint32_t temp[key_size];
	// 	memset(temp, 0, sizeof(temp));
	// 	if (api_get_entropy_form_returnbits(temp,key_size) < 0)
	// 	{

	// 		logger::handle().write(MODULE_LOG_EN,logging_level::error, MODULE_NAME, L"get_key: Error");
	// 		return;
	// 	}
	// 	else
	// 	{
	// 		std::vector<uint32_t> v;
	// 		v.assign(temp, temp + key_size);

	// 		logger::handle().write(MODULE_LOG_EN,logging_level::debug, MODULE_NAME, fmt::format(L"get_key:{}", v));
	// 		memcpy((void *)key, (void *)temp, sizeof(uint32_t) * key_size);
	// 	}
	// 	return;

	// }

#ifdef __cplusplus
}
#endif
