#include "lea.h"
#include "functions.h"
#include <cstdio>
#include <cstdint>

#ifdef __cplusplus
extern "C"
{
#endif

	void lea_test_vector() {

		uint32_t r_key_128[24][6] = { 0, };
		uint32_t lea_key_128[4] = { 0x0f1e2d3c, 0x4b5a6978, 0x8796a5b4, 0xc3d2e1f0 };
		uint32_t plaintext_128[4] = { 0x10111213, 0x14151617, 0x18191a1b, 0x1c1d1e1f };
		uint32_t ciphertext_128[4] = { 0, };


		lea_key_schedule_(lea_key_128, r_key_128, 128);
		lea_encryption_(plaintext_128, r_key_128, ciphertext_128, 128);

		printf("lea 128 Key: %0x %0x %0x %0x\n", lea_key_128[0], lea_key_128[1], lea_key_128[2], lea_key_128[3]);
		printf("lea 128 Plaintext: %0x %0x %0x %0x\n", plaintext_128[0], plaintext_128[1], plaintext_128[2], plaintext_128[3]);
		printf("lea 128 Ciphertext: %0x %0x %0x %0x\n\n", ciphertext_128[0], ciphertext_128[1], ciphertext_128[2], ciphertext_128[3]);


		uint32_t r_key_192[28][6] = { 0, };
		uint32_t lea_key_192[6] = { 0x0f1e2d3c, 0x4b5a6978, 0x8796a5b4, 0xc3d2e1f0, 0xf0e1d2c3, 0xb4a59687 };
		uint32_t plaintext_192[4] = { 0x20212223, 0x24252627, 0x28292a2b, 0x2c2d2e2f };
		uint32_t ciphertext_192[4] = { 0, };

		lea_key_schedule_(lea_key_192, r_key_192, 192);
		lea_encryption_(plaintext_192, r_key_192, ciphertext_192, 192);

		printf("lea 192 Key: %0x %0x %0x %0x %0x %0x\n", lea_key_192[0], lea_key_192[1], lea_key_192[2], lea_key_192[3], lea_key_192[4], lea_key_192[5]);
		printf("lea 192 Plaintext: %0x %0x %0x %0x\n", plaintext_192[0], plaintext_192[1], plaintext_192[2], plaintext_192[3]);
		printf("lea 192 Ciphertext: %0x %0x %0x %0x\n\n", ciphertext_192[0], ciphertext_192[1], ciphertext_192[2], ciphertext_192[3]);


		uint32_t r_key_256[32][6] = { 0, };
		uint32_t lea_key_256[8] = { 0x0f1e2d3c, 0x4b5a6978, 0x8796a5b4, 0xc3d2e1f0, 0xf0e1d2c3, 0xb4a59687, 0x78695a4b, 0x3c2d1e0f };
		uint32_t plaintext_256[4] = { 0x30313233, 0x34353637, 0x38393a3b, 0x3c3d3e3f };
		uint32_t ciphertext_256[4] = { 0, };


		lea_key_schedule_(lea_key_256, r_key_256, 256);
		lea_encryption_(plaintext_256, r_key_256, ciphertext_256, 256);

		printf("lea 256 Key: %0x %0x %0x %0x %0x %0x %0x %0x\n", lea_key_256[0], lea_key_256[1], lea_key_256[2], lea_key_256[3], lea_key_256[4], lea_key_256[5], lea_key_256[6], lea_key_256[7]);
		printf("lea 256 Plaintext: %0x %0x %0x %0x\n", plaintext_256[0], plaintext_256[1], plaintext_256[2], plaintext_256[3]);
		printf("lea 256 Ciphertext: %0x %0x %0x %0x\n", ciphertext_256[0], ciphertext_256[1], ciphertext_256[2], ciphertext_256[3]);

	}

	int main()
	{
		lea_test_vector();
		return 0;
	}

#ifdef __cplusplus
}
#endif
/*
lea 128 Key: 3c2d1e0f 78695a4b b4a59687 f0e1d2c3
lea 128 Plaintext: 13121110 17161514 1b1a1918 1f1e1d1c
lea 128 Ciphertext: 354ec89f 18c6c628 a7c73255 fd8b6404

lea 192 Key: 3c2d1e0f 78695a4b b4a59687 f0e1d2c3 c3d2e1f0 8796a5b4
lea 192 Plaintext: 23222120 27262524 2b2a2928 2f2e2d2c
lea 192 Ciphertext: 325eb96f 871bad5a 35f5dc8c f2c67476

lea 256 Key: 3c2d1e0f 78695a4b b4a59687 f0e1d2c3 c3d2e1f0 8796a5b4 4b5a6978 f1e2d3c
lea 256 Plaintext: 33323130 37363534 3b3a3938 3f3e3d3c
lea 256 Ciphertext: f6af51d6 c189b147 ca00893a 97e1f927
*/







