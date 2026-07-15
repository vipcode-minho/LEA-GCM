#include "lea.h"
#include "functions.h"
#include <cstdio>
#include <cstdint>
#include "lea_gcm.h"
#include <time.h>

#ifdef __cplusplus
extern "C"
{
#endif

    
// TTA 데이터 1(128)
void TTA_test1_128() {

	uint32_t IV[3] = { 0xCAFEBABE, 0xFACEDBAD, 0xDECAF888 };  //j0
	uint32_t key[4] = { 0xFEFFE992, 0x8665731C, 0x6D6A8F94, 0x67308308 };  
	uint32_t r_key[32][6] = { 0, };
    
	lea_key_schedule_(key, r_key,128);
	uint32_t H[4] = { 0, 0, 0, 0 }; //확인필요
	lea_encryption_(H, r_key, H,128);//첫번째 H : 평문, 세번째 H: 암호문




	uint32_t* plaintext = NULL;
	uint32_t* ciphertext = NULL;
	uint32_t* Associated_data = NULL;

	uint32_t pt_len = 0;
	uint32_t ct_len = 0;
	uint32_t A_len = 0;
	uint32_t tag[4] = { 0, };
	uint32_t* encrypted_counter_blocks= (uint32_t*)malloc(sizeof(uint32_t) * BLOCK_BYTE_LEN );
    if (encrypted_counter_blocks == NULL) {
        printf("Memory allocation failed!\n");
        return;
    } 
	uint32_t* counter_blocks = (uint32_t*)malloc(sizeof(uint32_t) * BLOCK_BYTE_LEN * (pt_len / BLOCK_BYTE_LEN + 1));
    if (counter_blocks == NULL) {
        printf("Memory allocation failed!\n");
        return;
    }
	lea_gcm_enc(IV, key, plaintext, Associated_data, pt_len, A_len, ciphertext, tag, counter_blocks,encrypted_counter_blocks);



	printf("TTA_test1_128_Tag : \n\n");
	for (int i = 0; i < 4; i++) printf("%x\n", tag[i]);
	printf("\n\n");

	uint32_t recovered_plaintext = NULL;
	// lea_gcm_dec(IV, key, recovered_plaintext, Associated_data, ct_len, A_len, ciphertext, tag, encrypted_counter_blocks);
	printf("\n\n");



}

// TTA 데이터 2(128)
// void TTA_test2_128() {

// 	uint32_t IV[3] = { 0xCAFEBABE, 0xFACEDBAD, 0xDECAF888 };
// 	uint32_t key[4] = { 0xFEFFE992, 0x8665731C, 0x6D6A8F94, 0x67308308 };
// 	uint32_t r_key[32][6] = { 0, };
// 	lea_key_schedule(key, r_key);
// 	uint32_t H[4] = { 0, 0, 0, 0 };
// 	lea_encryption(H, r_key, H);


// 	uint32_t encrypted_counter_blocks[20] = { 0, };
// 	uint32_t plaintext[16] = { 0xD9313225, 0xF88406E5, 0xA55909C5, 0xAFF5269A, 0x86A7A953, 0x1534F7DA, 0x2E4C303D, 0x8A318A72, 0x1C3C0C95, 0x95680953, 0x2FCF0E24, 0x49A6B525, 0xB16AEDF5, 0xAA0DE657, 0xBA637B39, 0x1AAFD255 };
// 	uint32_t ciphertext[16] = { 0, };
// 	uint32_t Associated_data = NULL;

// 	uint32_t pt_len = 16;
// 	uint32_t ct_len = 16;
// 	uint32_t A_len = 0;
// 	uint32_t tag[4] = { 0, };


// 	lea_gcm_enc(IV, key, plaintext, Associated_data, pt_len, A_len, ciphertext, tag, encrypted_counter_blocks);

// 	printf("\n\n");
// 	printf("TTA_test2_128_Ciphertext : \n\n");
// 	for (int i = 0; i < 16; i++) printf("%x\n", ciphertext[i]);
// 	printf("\n\n");


// 	printf("TTA_test2_128_Tag : \n\n");
// 	for (int i = 0; i < 4; i++) printf("%x\n", tag[i]);
// 	printf("\n\n");

// 	uint32_t recovered_plaintext[16] = { 0 };
// 	// lea_gcm_dec(IV, key, recovered_plaintext, Associated_data, ct_len, A_len, ciphertext, tag, encrypted_counter_blocks);
// 	printf("\n\n");

// 	printf("TTA_test2_128_Recovered_plaintext : \n\n");
// 	for (int i = 0; i < 16; i++) printf("%x\n", recovered_plaintext[i]);
// 	printf("\n\n");


// }

// // TTA 데이터 5(128)
// void TTA_test5_128() {

// 	uint32_t IV[3] = { 0xCAFEBABE, 0xFACEDBAD, 0xDECAF888 };
// 	uint32_t key[4] = { 0xFEFFE992, 0x8665731C, 0x6D6A8F94, 0x67308308 };
// 	uint32_t r_key[32][6] = { 0, };
// 	lea_key_schedule(key, r_key);
// 	uint32_t H[4] = { 0, 0, 0, 0 };
// 	lea_encryption(H, r_key, H);

// 	uint32_t encrypted_counter_blocks[16] = { 0, };
// 	uint32_t plaintext[15] = { 0xD9313225, 0xF88406E5, 0xA55909C5, 0xAFF5269A, 0x86A7A953, 0x1534F7DA, 0x2E4C303D, 0x8A318A72, 0x1C3C0C95, 0x95680953, 0x2FCF0E24, 0x49A6B525, 0xB16AEDF5, 0xAA0DE657, 0xBA637B39 };
// 	uint32_t ciphertext[15] = { 0, };
// 	uint32_t Associated_data[5] = { 0x3AD77BB4, 0x0D7A3660, 0xA89ECAF3, 0x2466EF97, 0xF5D3D585 };

// 	uint32_t pt_len = 15;
// 	uint32_t ct_len = 15;
// 	uint32_t A_len = 5;
// 	uint32_t tag[4] = { 0, };

// 	lea_gcm_enc(IV, key, plaintext, Associated_data, pt_len, A_len, ciphertext, tag, encrypted_counter_blocks);

// 	printf("\n\n");
// 	printf("TTA_test5_128_Ciphertext : \n\n");
// 	for (int i = 0; i < 15; i++) printf("%x\n", ciphertext[i]);
// 	printf("\n\n");


// 	printf("TTA_test5_128_Tag : \n\n");
// 	for (int i = 0; i < 4; i++) printf("%x\n", tag[i]);
// 	printf("\n\n");

// 	uint32_t recovered_plaintext[15] = { 0 };
// 	lea_gcm_dec(IV, key, recovered_plaintext, Associated_data, ct_len, A_len, ciphertext, tag, encrypted_counter_blocks);
// 	printf("\n\n");

// 	printf("TTA_test5_128_Recovered_plaintext : \n\n");
// 	for (int i = 0; i < 15; i++) printf("%x\n", recovered_plaintext[i]);
// 	printf("\n\n");

// }



// // TTA 데이터 1(192)
// void TTA_test1_192() {

// 	uint32_t IV[3] = { 0xCAFEBABE, 0xFACEDBAD, 0xDECAF888 };
// 	uint32_t key[6] = { 0xFEFFE992, 0x8665731C, 0x6D6A8F94, 0x67308308, 0xFEFFE992, 0x8665731C };
// 	uint32_t r_key[32][6] = { 0, };
// 	lea_key_schedule(key, r_key);
// 	uint32_t H[4] = { 0, 0, 0, 0 };
// 	lea_encryption(H, r_key, H);

// 	uint32_t encrypted_counter_blocks[4] = { 0, };
// 	uint32_t plaintext = NULL;
// 	uint32_t ciphertext = NULL;
// 	uint32_t Associated_data = NULL;

// 	uint32_t pt_len = 0;
// 	uint32_t ct_len = 0;
// 	uint32_t A_len = 0;
// 	uint32_t tag[4] = { 0, };

// 	lea_gcm_enc(IV, key, plaintext, Associated_data, pt_len, A_len, ciphertext, tag, encrypted_counter_blocks);



// 	printf("TTA_test1_192_Tag : \n\n");
// 	for (int i = 0; i < 4; i++) printf("%x\n", tag[i]);
// 	printf("\n\n");

// 	uint32_t recovered_plaintext = NULL;
// 	lea_gcm_dec(IV, key, recovered_plaintext, Associated_data, ct_len, A_len, ciphertext, tag, encrypted_counter_blocks);
// 	printf("\n\n");



// }

// // TTA 데이터 2(192)
// void TTA_test2_192() {

// 	uint32_t IV[3] = { 0xCAFEBABE, 0xFACEDBAD, 0xDECAF888 };
// 	uint32_t key[6] = { 0xFEFFE992, 0x8665731C, 0x6D6A8F94, 0x67308308, 0xFEFFE992, 0x8665731C };
// 	uint32_t r_key[32][6] = { 0, };
// 	lea_key_schedule(key, r_key);
// 	uint32_t H[4] = { 0, 0, 0, 0 };
// 	lea_encryption(H, r_key, H);

// 	uint32_t encrypted_counter_blocks[20] = { 0, };
// 	uint32_t plaintext[16] = { 0xD9313225, 0xF88406E5, 0xA55909C5, 0xAFF5269A, 0x86A7A953, 0x1534F7DA, 0x2E4C303D, 0x8A318A72, 0x1C3C0C95, 0x95680953, 0x2FCF0E24, 0x49A6B525, 0xB16AEDF5, 0xAA0DE657, 0xBA637B39, 0x1AAFD255 };
// 	uint32_t ciphertext[16] = { 0, };
// 	uint32_t Associated_data = NULL;

// 	uint32_t pt_len = 16;
// 	uint32_t ct_len = 16;
// 	uint32_t A_len = 0;
// 	uint32_t tag[4] = { 0, };

// 	lea_gcm_enc(IV, key, plaintext, Associated_data, pt_len, A_len, ciphertext, tag, encrypted_counter_blocks);

// 	printf("\n\n");
// 	printf("TTA_test2_192_Ciphertext : \n\n");
// 	for (int i = 0; i < 16; i++) printf("%x\n", ciphertext[i]);
// 	printf("\n\n");


// 	printf("TTA_test2_192_Tag : \n\n");
// 	for (int i = 0; i < 4; i++) printf("%x\n", tag[i]);
// 	printf("\n\n");

// 	uint32_t recovered_plaintext[16] = { 0 };
// 	lea_gcm_dec(IV, key, recovered_plaintext, Associated_data, ct_len, A_len, ciphertext, tag, encrypted_counter_blocks);
// 	printf("\n\n");

// 	printf("TTA_test2_192_Recovered_plaintext : \n\n");
// 	for (int i = 0; i < 16; i++) printf("%x\n", recovered_plaintext[i]);
// 	printf("\n\n");

// }

// // TTA 데이터 5(192)
// void TTA_test5_192() {

// 	uint32_t IV[3] = { 0xCAFEBABE, 0xFACEDBAD, 0xDECAF888 };
// 	uint32_t key[6] = { 0xFEFFE992, 0x8665731C, 0x6D6A8F94, 0x67308308, 0xFEFFE992, 0x8665731C };
// 	uint32_t r_key[32][6] = { 0, };
// 	lea_key_schedule(key, r_key);
// 	uint32_t H[4] = { 0, 0, 0, 0 };
// 	lea_encryption(H, r_key, H);

// 	uint32_t encrypted_counter_blocks[16] = { 0, };
// 	uint32_t plaintext[15] = { 0xD9313225, 0xF88406E5, 0xA55909C5, 0xAFF5269A, 0x86A7A953, 0x1534F7DA, 0x2E4C303D, 0x8A318A72, 0x1C3C0C95, 0x95680953, 0x2FCF0E24, 0x49A6B525, 0xB16AEDF5, 0xAA0DE657, 0xBA637B39 };
// 	uint32_t ciphertext[15] = { 0, };
// 	uint32_t Associated_data[5] = { 0x3AD77BB4, 0x0D7A3660, 0xA89ECAF3, 0x2466EF97, 0xF5D3D585 };

// 	uint32_t pt_len = 15;
// 	uint32_t ct_len = 15;
// 	uint32_t A_len = 5;
// 	uint32_t tag[4] = { 0, };

// 	lea_gcm_enc(IV, key, plaintext, Associated_data, pt_len, A_len, ciphertext, tag, encrypted_counter_blocks);

// 	printf("\n\n");
// 	printf("TTA_test5_192_Ciphertext : \n\n");
// 	for (int i = 0; i < 15; i++) printf("%x\n", ciphertext[i]);
// 	printf("\n\n");


// 	printf("TTA_test5_192_Tag : \n\n");
// 	for (int i = 0; i < 4; i++) printf("%x\n", tag[i]);
// 	printf("\n\n");

// 	uint32_t recovered_plaintext[15] = { 0 };
// 	lea_gcm_dec(IV, key, recovered_plaintext, Associated_data, ct_len, A_len, ciphertext, tag, encrypted_counter_blocks);
// 	printf("\n\n");

// 	printf("TTA_test5_192_Recovered_plaintext : \n\n");
// 	for (int i = 0; i < 15; i++) printf("%x\n", recovered_plaintext[i]);
// 	printf("\n\n");

// }



// // TTA 데이터 1(256)
// void TTA_test1_256() {

// 	uint32_t IV[3] = { 0xCAFEBABE, 0xFACEDBAD, 0xDECAF888 };
// 	uint32_t key[8] = { 0xFEFFE992, 0x8665731C, 0x6D6A8F94, 0x67308308, 0xFEFFE992, 0x8665731C, 0x6D6A8F94, 0x67308308 };
// 	uint32_t r_key[32][6] = { 0, };
// 	lea_key_schedule(key, r_key);
// 	uint32_t H[4] = { 0, 0, 0, 0 };
// 	lea_encryption(H, r_key, H);

// 	uint32_t encrypted_counter_blocks[4] = { 0, };
// 	uint32_t plaintext = NULL;
// 	uint32_t ciphertext = NULL;
// 	uint32_t Associated_data = NULL;

// 	uint32_t pt_len = 0;
// 	uint32_t ct_len = 0;
// 	uint32_t A_len = 0;
// 	uint32_t tag[4] = { 0, };

// 	lea_gcm_enc(IV, key, plaintext, Associated_data, pt_len, A_len, ciphertext, tag, encrypted_counter_blocks);



// 	printf("TTA_test1_256_Tag : \n\n");
// 	for (int i = 0; i < 4; i++) printf("%x\n", tag[i]);
// 	printf("\n\n");

// 	uint32_t recovered_plaintext = NULL;
// 	lea_gcm_dec(IV, key, recovered_plaintext, Associated_data, ct_len, A_len, ciphertext, tag, encrypted_counter_blocks);
// 	printf("\n\n");



// }

// // TTA 데이터 2(256)
// void TTA_test2_256() {

// 	uint32_t IV[3] = { 0xCAFEBABE, 0xFACEDBAD, 0xDECAF888 };
// 	uint32_t key[8] = { 0xFEFFE992, 0x8665731C, 0x6D6A8F94, 0x67308308, 0xFEFFE992, 0x8665731C, 0x6D6A8F94, 0x67308308 };
// 	uint32_t r_key[32][6] = { 0, };
// 	lea_key_schedule(key, r_key);
// 	uint32_t H[4] = { 0, 0, 0, 0 };
// 	lea_encryption(H, r_key, H);

// 	uint32_t encrypted_counter_blocks[20] = { 0, };
// 	uint32_t plaintext[16] = { 0xD9313225, 0xF88406E5, 0xA55909C5, 0xAFF5269A, 0x86A7A953, 0x1534F7DA, 0x2E4C303D, 0x8A318A72, 0x1C3C0C95, 0x95680953, 0x2FCF0E24, 0x49A6B525, 0xB16AEDF5, 0xAA0DE657, 0xBA637B39, 0x1AAFD255 };
// 	uint32_t ciphertext[16] = { 0, };
// 	uint32_t Associated_data = NULL;

// 	uint32_t pt_len = 16;
// 	uint32_t ct_len = 16;
// 	uint32_t A_len = 0;
// 	uint32_t tag[4] = { 0, };

// 	lea_gcm_enc(IV, key, plaintext, Associated_data, pt_len, A_len, ciphertext, tag, encrypted_counter_blocks);

// 	printf("\n\n");
// 	printf("TTA_test2_256_Ciphertext : \n\n");
// 	for (int i = 0; i < 16; i++) printf("%x\n", ciphertext[i]);
// 	printf("\n\n");


// 	printf("TTA_test2_256_Tag : \n\n");
// 	for (int i = 0; i < 4; i++) printf("%x\n", tag[i]);
// 	printf("\n\n");

// 	uint32_t recovered_plaintext[16] = { 0 };
// 	lea_gcm_dec(IV, key, recovered_plaintext, Associated_data, ct_len, A_len, ciphertext, tag, encrypted_counter_blocks);
// 	printf("\n\n");

// 	printf("TTA_test2_256_Recovered_plaintext : \n\n");
// 	for (int i = 0; i < 16; i++) printf("%x\n", recovered_plaintext[i]);
// 	printf("\n\n");

// }

// // TTA 데이터 5(256)
// void TTA_test5_256() {

// 	uint32_t IV[3] = { 0xCAFEBABE, 0xFACEDBAD, 0xDECAF888 };
// 	uint32_t key[8] = { 0xFEFFE992, 0x8665731C, 0x6D6A8F94, 0x67308308, 0xFEFFE992, 0x8665731C, 0x6D6A8F94, 0x67308308 };
// 	uint32_t r_key[32][6] = { 0, };
// 	lea_key_schedule(key, r_key);
// 	uint32_t H[4] = { 0, 0, 0, 0 };
// 	lea_encryption(H, r_key, H);

// 	uint32_t encrypted_counter_blocks[16] = { 0, };
// 	uint32_t plaintext[15] = { 0xD9313225, 0xF88406E5, 0xA55909C5, 0xAFF5269A, 0x86A7A953, 0x1534F7DA, 0x2E4C303D, 0x8A318A72, 0x1C3C0C95, 0x95680953, 0x2FCF0E24, 0x49A6B525, 0xB16AEDF5, 0xAA0DE657, 0xBA637B39 };
// 	uint32_t ciphertext[15] = { 0, };
// 	uint32_t Associated_data[5] = { 0x3AD77BB4, 0x0D7A3660, 0xA89ECAF3, 0x2466EF97, 0xF5D3D585 };

// 	uint32_t pt_len = 15;
// 	uint32_t ct_len = 15;
// 	uint32_t A_len = 5;
// 	uint32_t tag[4] = { 0, };

// 	lea_gcm_enc(IV, key, plaintext, Associated_data, pt_len, A_len, ciphertext, tag, encrypted_counter_blocks);

// 	printf("\n\n");
// 	printf("TTA_test5_256_Ciphertext : \n\n");
// 	for (int i = 0; i < 15; i++) printf("%x\n", ciphertext[i]);
// 	printf("\n\n");


// 	printf("TTA_test5_256_Tag : \n\n");
// 	for (int i = 0; i < 4; i++) printf("%x\n", tag[i]);
// 	printf("\n\n");

// 	uint32_t recovered_plaintext[15] = { 0 };
// 	lea_gcm_dec(IV, key, recovered_plaintext, Associated_data, ct_len, A_len, ciphertext, tag, encrypted_counter_blocks);
// 	printf("\n\n");

// 	printf("TTA_test5_256_Recovered_plaintext : \n\n");
// 	for (int i = 0; i < 15; i++) printf("%x\n", recovered_plaintext[i]);
// 	printf("\n\n");

// }



// void encrypt_bin_file() {
// 	uint32_t IV[3] = { 0, 0, 0 };
// 	uint32_t key[4] = { 1, 2, 3, 4 };
// 	uint32_t* encrypted_counter_blocks = (uint32_t*)malloc(5000004 * sizeof(uint32_t));	   // 평문보다 블럭이 4개 많아야 함
// 	uint32_t* plaintext = (uint32_t*)malloc(5000000 * sizeof(uint32_t));
// 	uint32_t* ciphertext = (uint32_t*)malloc(5000000 * sizeof(uint32_t));
// 	uint32_t* recovered_plaintext = (uint32_t*)malloc(5000000 * sizeof(uint32_t));
// 	uint32_t Associated_data = NULL;
// 	uint32_t pt_len = 5000000;
// 	uint32_t ct_len = 5000000;
// 	uint32_t A_len = 0;
// 	uint32_t tag[4] = { 0, };


// 	int j;
// 	uint32_t A = 0;

// 	FILE* fp = fopen("plaintext.bin", "rb");
// 	FILE* fp_1 = fopen("ciphertext.bin", "ab");

// 	for (j = 0; j < 5000000; j++)
// 	{
// 		fread(&A, sizeof(uint32_t), 1, fp);
// 		plaintext[j] = A;
// 	}


// 	clock_t start, end;
// 	double cpu_time_used;
// 	double speed_of_encryption;
// 	start = clock(); //측정 시작 시간

// 	lea_gcm_enc(IV, key, plaintext, Associated_data, pt_len, A_len, ciphertext, tag, encrypted_counter_blocks);

// 	end = clock(); // 측정 종료 시간
// 	cpu_time_used = ((double)(end - start)) / CLOCKS_PER_SEC;
// 	speed_of_encryption = 160 / cpu_time_used; // 백만 바이트 암호화속도 계산

// 	printf("\n\n");
// 	printf("LEA GCM 암호화 시간: %f 초\n", cpu_time_used);
// 	printf("LEA GCM 암호화 속도: %f Mbps\n", speed_of_encryption);

// 	for (j = 0; j < 5000000; j++) {
// 		fwrite(&ciphertext[j], sizeof(uint32_t), 1, fp_1);
// 	}

// 	free(encrypted_counter_blocks);
// 	free(plaintext);
// 	free(ciphertext);
// 	free(recovered_plaintext);

// 	fclose(fp);
// 	fclose(fp_1);
// }




int main() {

	TTA_test1_128();
	// TTA_test2_128();
	// TTA_test5_128();

	//TTA_test1_192();
	//TTA_test2_192();
	//TTA_test5_192();

	//TTA_test1_256();
	//TTA_test2_256();
	//TTA_test5_256();
	

	//encrypt_bin_file();

	return 1;

}

#ifdef __cplusplus
}
#endif