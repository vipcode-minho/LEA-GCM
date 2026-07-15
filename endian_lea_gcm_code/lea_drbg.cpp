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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <malloc.h>
#include <math.h>

// using namespace logging;
// using namespace Camera;

#define MODULE_NAME L"LEA_DRGB"

#ifdef __cplusplus
extern "C"
{
#endif

#include "lea.h"
#include "functions.h"
// #include "cipher_api.h"

	// KEY_SIZE 세개(128, 192, 256) 중 하나 선택후 입력, 현재 128로 설정
	//================================================================================================================================

	// #define KEY_SIZE 128



	// #define lea_encryption(x, y, z) lea_encryption(x, y, z, KEY_SIZE)
	// #define lea_key_schedule(x, y) lea_key_schedule(x, y, KEY_SIZE)
	uint32_t lea_r_key[RK][6] = {
		0,
	};

	//================================================================================================================================



	// provided_data를 이용하여 drbg_state의 v와 key값을 업데이트
	void ctr_drbg_update(uint32_t *provided_data, kmu_drbg_state **drbg_state)
	{
		uint32_t *seed_temp = NULL;
		seed_temp = (uint32_t *)calloc(SEED_BYTE_LEN, sizeof(uint32_t));
		uint32_t *temp = NULL;
		temp = (uint32_t *)calloc(SEED_BYTE_LEN, sizeof(uint32_t));
		uint32_t *temp_block = NULL;
		temp_block = (uint32_t *)calloc(BLOCK_BYTE_LEN, sizeof(uint32_t));
		int i = 0;
		while (i < (SEED_BYTE_LEN / BLOCK_BYTE_LEN))
		{
			add_one((*drbg_state)->v, BLOCK_BYTE_LEN);
			lea_key_schedule((*drbg_state)->key, lea_r_key);
			lea_encryption((*drbg_state)->v, lea_r_key, temp_block);
			connection(seed_temp, seed_temp, temp_block, (i * BLOCK_BYTE_LEN), BLOCK_BYTE_LEN);
			i++;
		}
		leftmost(temp, seed_temp, SEED_BYTE_LEN);
		exclusive_or(temp, temp, provided_data, SEED_BYTE_LEN, SEED_BYTE_LEN);
		leftmost((*drbg_state)->key, temp, KEY_BYTE_LEN);
		rightmost((*drbg_state)->v, temp, SEED_BYTE_LEN, BLOCK_BYTE_LEN);

		free(temp);
		free(temp_block);
		free(seed_temp);
	}

	// entropyinput와 personalization XOR 시킨 값으로 v, key 값 업데이트, reseed_counter 1로 초기화
	void ctr_drbg_instantiation(uint32_t *entropyinput, uint32_t *personalization, kmu_drbg_state **drbg_state)
	{
		uint32_t *seed = NULL;
		seed = (uint32_t *)calloc(SEED_BYTE_LEN, sizeof(uint32_t));
		exclusive_or(seed, personalization, entropyinput, SEED_BYTE_LEN, SEED_BYTE_LEN);
		ctr_drbg_update(seed, drbg_state);
		(*drbg_state)->reseed_counter = 1;
		free(seed);
	}

// lea_entropy.txt(16진수 숫자의 나열) 파일의 8 * SEED_BYTE_LEN * count 위치부터 8 * SEED_BYTE_LEN 만큼의 숫자를 취함.
// 숫자 8개가 32비트를 이루어 entropyinput[i](i :0 ~ SEED_BYTE_LEN - 1)에 저장됨.

// #if 0
#if 1	
	void get_entropy(int count, uint32_t entropyinput[SEED_BYTE_LEN])
	{
		FILE *fp = fopen("lea_entropy.txt", "rb");

		memset(entropyinput, 0, sizeof(uint32_t) * SEED_BYTE_LEN);
		fseek(fp, (8 * SEED_BYTE_LEN * count), SEEK_SET);
		unsigned char c1, c2;
		int i = 0;
		unsigned char sum;
		for (i = 0; i < SEED_BYTE_LEN; i++)
		{
			for (int j = 3; j >= 0; j--)
			{
				c1 = ascii_to_hex(fgetc(fp));
				c2 = ascii_to_hex(fgetc(fp));
				sum = ((c1 << 4) | c2);
				entropyinput[i] += (sum << (8 * j));
			}
		}
	}
#else
	void get_entropy(int count, uint32_t entropyinput[SEED_BYTE_LEN])
	{
		uint32_t temp[SEED_BYTE_LEN];
		memset(temp, 0, sizeof(temp));

		if (api_get_entropy_from_pool(temp, SEED_BYTE_LEN) < 0)
		{

			logger::handle().write(logging_enable::logging_on,logging_level::error, MODULE_NAME, L"get_entropy: Error");
			return;
		}
		else
		{
			std::vector<uint32_t> v;
			v.assign(temp, temp + 8);

			logger::handle().write(logging_enable::logging_on,logging_level::debug, MODULE_NAME, fmt::format(L"entropy:{}", v));
			memcpy((void *)entropyinput, (void *)temp, sizeof(uint32_t) * SEED_BYTE_LEN);
		}
	}
#endif

// #if 0
#if 1	// 테스트 벡터를 맞춰보기 위해 임시적으로 if문을 변환(카메라 엔트로피로 받을 때는 다시 if 0 으로 변경)
	// get_entropy와 동일
	void get_reseed_entropy(int count, uint32_t reseed_entropyinput[SEED_BYTE_LEN])
	{
		FILE *fp = fopen("lea_reseed_entropy.txt", "rb");
		memset(reseed_entropyinput, 0, sizeof(uint32_t) * SEED_BYTE_LEN);
		fseek(fp, (8 * SEED_BYTE_LEN * count), SEEK_SET);
		unsigned char c1, c2;
		int i = 0;
		unsigned char sum;
		for (i = 0; i < SEED_BYTE_LEN; i++)
		{
			for (int j = 3; j >= 0; j--)
			{
				c1 = ascii_to_hex(fgetc(fp));
				c2 = ascii_to_hex(fgetc(fp));
				sum = ((c1 << 4) | c2);
				reseed_entropyinput[i] += (sum << (8 * j));
			}
		}
	}
#else
	void get_reseed_entropy(int count, uint32_t reseed_entropyinput[SEED_BYTE_LEN])
	{
		uint32_t temp[SEED_BYTE_LEN];
		memset(temp, 0, sizeof(temp));

		if (api_get_entropy_from_pool(temp, SEED_BYTE_LEN) < 0)
		{

			logger::handle().write(logging_enable::logging_on,logging_level::error, MODULE_NAME, L"get_entropy: Error");
			return;
		}
		else
		{
			std::vector<uint32_t> v;
			v.assign(temp, temp + 8);

			logger::handle().write(logging_enable::logging_on,logging_level::debug, MODULE_NAME, fmt::format(L"entropy:{}", v));
			memcpy((void *)reseed_entropyinput, (void *)temp, sizeof(uint32_t) * SEED_BYTE_LEN);
		}
	}
#endif

	// entropyinput와 additional를 이용하여 drbg_state의 v, key를 업데이트, reseed_counter 1로 초기화, reseed_time을 하나 증가.
	void ctr_drbg_reseed(uint32_t *entropyinput, uint32_t *additional, kmu_drbg_state **drbg_state)
	{
		uint32_t *seed_material = NULL;
		seed_material = (uint32_t *)calloc(SEED_BYTE_LEN, sizeof(uint32_t));
		exclusive_or(seed_material, entropyinput, additional, SEED_BYTE_LEN, SEED_BYTE_LEN);
		ctr_drbg_update(seed_material, drbg_state);
		(*drbg_state)->reseed_counter = 1;
		(*drbg_state)->reseed_time++;

		free(seed_material);
	}

	// 1. 카운터 값이 너무 큰지 검사, 너무 클 경우 새로운 엔트로피(reseed entropy)로 v, key 업데이트, 카운터 초기화, reseed time 1 증가
	// 2. drbg_state의 현재 v, key 값으로 CTR 돌려서 천만비트 생성하여 returned_bits에 저장
	void ctr_drbg_generate(uint32_t *returned_bits, uint32_t *additional, kmu_drbg_state **drbg_state)
	{

		uint32_t reseed_entropyinput[8];
		if (((*drbg_state)->reseed_counter * (RETURNED_NUMBER / BLOCK_BYTE_LEN)) > RESEED_INTERVAL)
		{
			get_reseed_entropy((*drbg_state)->reseed_time, reseed_entropyinput);
			ctr_drbg_reseed(reseed_entropyinput, additional, drbg_state);
		}

		uint32_t *requested_temp = NULL;
		requested_temp = (uint32_t *)calloc(RETURNED_NUMBER, sizeof(uint32_t));
		uint32_t *temp_block = NULL;
		temp_block = (uint32_t *)calloc(BLOCK_BYTE_LEN, sizeof(uint32_t));

		int i = 0;
		while (i < (RETURNED_NUMBER / BLOCK_BYTE_LEN))
		{
			add_one((*drbg_state)->v, BLOCK_BYTE_LEN);
			lea_key_schedule((*drbg_state)->key, lea_r_key);
			lea_encryption((*drbg_state)->v, lea_r_key, temp_block);
			connection(requested_temp, requested_temp, temp_block, (i * BLOCK_BYTE_LEN), BLOCK_BYTE_LEN);
			i++;
		}
		leftmost(requested_temp, requested_temp, RETURNED_NUMBER);
		memcpy(returned_bits, requested_temp, sizeof(uint32_t) * RETURNED_NUMBER);
		ctr_drbg_update(additional, drbg_state);
		(*drbg_state)->reseed_counter++;

		free(temp_block);
		free(requested_temp);
	}

	void ctr_drbg_generate_0(uint32_t *returned_bits, size_t returned, uint32_t *additional, kmu_drbg_state **drbg_state)
	{

		uint32_t reseed_entropyinput[8];
		if (((*drbg_state)->reseed_counter * (returned / BLOCK_BYTE_LEN)) > RESEED_INTERVAL)
		{
			get_reseed_entropy((*drbg_state)->reseed_time, reseed_entropyinput);
			ctr_drbg_reseed(reseed_entropyinput, additional, drbg_state);
		}

		uint32_t *requested_temp = NULL;
		requested_temp = (uint32_t *)calloc(returned, sizeof(uint32_t));
		uint32_t *temp_block = NULL;
		temp_block = (uint32_t *)calloc(BLOCK_BYTE_LEN, sizeof(uint32_t));

		int i = 0;
		while (i < (returned / BLOCK_BYTE_LEN))
		{
			add_one((*drbg_state)->v, BLOCK_BYTE_LEN);
			lea_key_schedule((*drbg_state)->key, lea_r_key);
			lea_encryption((*drbg_state)->v, lea_r_key, temp_block);
			connection(requested_temp, requested_temp, temp_block, (i * BLOCK_BYTE_LEN), BLOCK_BYTE_LEN);
			i++;
		}

		leftmost(requested_temp, requested_temp, returned);

		for (int j=0; j<returned; j++)
		{
			returned_bits[j] = endian_correction(requested_temp[j]);
			// lea로 난수를 전부 만든 후에 마지막에 반환하기 전에 엔디안 변환을 한번 더 해줌
			// (lea 암호화 함수에서 나오는 데이터가 엔디안이 뒤집혀 있기 때문에)
		}
		// memcpy(returned_bits, requested_temp, sizeof(uint32_t) * returned);

		ctr_drbg_update(additional, drbg_state);
		(*drbg_state)->reseed_counter++;

		free(temp_block);
		free(requested_temp);
	}

	void ctr_drbg_un_instantiation(kmu_drbg_state **drbg_state)
	{

		memset((*drbg_state)->key, 0, KEY_BYTE_LEN);
		memset((*drbg_state)->v, 0, BLOCK_BYTE_LEN);
	}

	void ctr_drbg(int r)
	{
		kmu_drbg_state *drbg_state = NULL;
		drbg_state = (kmu_drbg_state *)malloc(sizeof(kmu_drbg_state));

		uint32_t entropyinput[SEED_BYTE_LEN];
		uint32_t *personalization = NULL;
		uint32_t *additional = NULL;
		uint32_t *returned_bits = NULL;

		personalization = (uint32_t *)calloc(SEED_BYTE_LEN, sizeof(uint32_t));
		additional = (uint32_t *)calloc(SEED_BYTE_LEN, sizeof(uint32_t));
		returned_bits = (uint32_t *)calloc(RETURNED_NUMBER, sizeof(uint32_t));

		(drbg_state)->test_flag = r;
		(drbg_state)->reseed_use = USE;
		(drbg_state)->df_use = NO_USE;
		(drbg_state)->reseed_counter = 0;
		drbg_state->reseed_time = 0;
		(drbg_state)->key = NULL;
		(drbg_state)->key = (uint32_t *)calloc(KEY_BYTE_LEN, sizeof(uint32_t));
		(drbg_state)->v = NULL;
		(drbg_state)->v = (uint32_t *)calloc(BLOCK_BYTE_LEN, sizeof(uint32_t));
		(drbg_state)->security_strength = 0;

		get_entropy(r, entropyinput);
		ctr_drbg_instantiation(entropyinput, personalization, &drbg_state);
		ctr_drbg_generate_0(returned_bits,RETURNED_NUMBER,additional, &drbg_state);
		FILE *pseudo_number = NULL;
		pseudo_number = fopen("LEA_random.bin", "ab");
		for (int j = 0; j < RETURNED_NUMBER; j++)
		{
			fwrite(&returned_bits[j], sizeof(int), 1, pseudo_number);
			
		}
		fclose(pseudo_number);
		ctr_drbg_un_instantiation(&drbg_state);

		free((drbg_state)->key);
		free((drbg_state)->v);
		free(personalization);
		free(additional);
		free(returned_bits);
		free(drbg_state);
	}

	void ctr_drbg_0(int r, uint32_t *return_buffer, size_t returned)
	{
		assert(return_buffer);
		assert((returned != 0));
		kmu_drbg_state *drbg_state = NULL;
		drbg_state = (kmu_drbg_state *)malloc(sizeof(kmu_drbg_state));

		uint32_t entropyinput[SEED_BYTE_LEN];
		uint32_t *personalization = NULL;
		uint32_t *additional = NULL;
		uint32_t *returned_bits = NULL;

		personalization = (uint32_t *)calloc(SEED_BYTE_LEN, sizeof(uint32_t));
		additional = (uint32_t *)calloc(SEED_BYTE_LEN, sizeof(uint32_t));

		(drbg_state)->test_flag = r;
		(drbg_state)->reseed_use = USE;
		(drbg_state)->df_use = NO_USE;
		(drbg_state)->reseed_counter = 0;
		drbg_state->reseed_time = 0;
		(drbg_state)->key = NULL;
		(drbg_state)->key = (uint32_t *)calloc(KEY_BYTE_LEN, sizeof(uint32_t));
		(drbg_state)->v = NULL;
		(drbg_state)->v = (uint32_t *)calloc(BLOCK_BYTE_LEN, sizeof(uint32_t));
		(drbg_state)->security_strength = 0;

		get_entropy(r, entropyinput);
		ctr_drbg_instantiation(entropyinput, personalization, &drbg_state);
		ctr_drbg_generate_0(return_buffer,returned,additional, &drbg_state);
		FILE *pseudo_number = NULL;
		pseudo_number = fopen("LEA_random.bin", "ab");
		for (int j = 0; j < returned; j++)
		{
			fwrite(&return_buffer[j], sizeof(int), 1, pseudo_number);
		}
		fclose(pseudo_number);
		ctr_drbg_un_instantiation(&drbg_state);

		free((drbg_state)->key);
		free((drbg_state)->v);
		free(personalization);
		free(additional);
		free(returned_bits);
		free(drbg_state);
	}


	int main()
	{
		uint32_t returned_bits[8] = {0, };

		ctr_drbg_0(0, returned_bits, 8);
	}

	/* DRBG 출력: 9BB8AE24 AEA46911 E03E7880 151F1040 E9D597EB 8EA3F35C 7BA4BB42 E25C8831 */
   

#ifdef __cplusplus
}
#endif