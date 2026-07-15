#include "functions.h"

typedef unsigned int uint;


#ifdef __cplusplus
extern "C"
{
#endif

void show_int_hex(uint* x, int len) {
	for (int i = 0; i < len; i++)
		printf("%08x", x[i]);
	printf("\n");
}

void rightmost(uint* out, uint* x, int x_len, int a) {
	if (x_len == a) return;
	memcpy(out, (x + x_len - a), (sizeof(uint) * a));
}

void leftmost(uint* out, uint* x, int a) {
	memmove(out, x, (sizeof(uint) * a));
}

void add_one(uint* x, int x_len) {
	for (int i = x_len - 1; i > 0; i--) {
		x[i] += 1;
		if (x[i] != 0) return;
	}
}


void exclusive_or(uint* out, uint* x, uint* y, int x_len, int y_len) {
	for (int i = 0; i < x_len; i++)
		out[i] = x[i] ^ y[i];
}
// out에 x의 x_len길이만큼 저장 뒤 y의 y_len길이만큼을 바로 뒤에 붙임
void connection(uint* out, uint* x, uint* y, int x_len, int y_len) {
	if (x_len == 1) x_len = 0;
	for (int i = 0; i < x_len; i++) {
		out[i] = x[i];
	}
	for (int i = 0; i < y_len; i++) {
		out[x_len + i] = y[i];
	}
}
void zero_padding(uint* out, uint* x, int x_len, int len) {
	free(out);
	out = (uint*)calloc(len, sizeof(uint));
	memcpy(out, x, (sizeof(uint) * x_len));
}

// little endian : {1,2,3,4}는 x^24 + x^17 + (x^9 + x^8) + x^4
void GF_xtime(uint p[4]) {

	uint mask1 = 0x80000000;
	mask1 = (mask1 & p[0]) >> 31;

	uint mask2 = 0x80000000;
	mask2 = (mask2 & p[1]) >> 31;

	uint mask3 = 0x80000000;
	mask3 = (mask3 & p[2]) >> 31;

	uint mask4 = 0x80000000;
	mask4 = (mask4 & p[3]) >> 31;


	p[3] = (p[3] << 1) ^ (135 * mask1);
	p[2] = (p[2] << 1) + mask4;
	p[1] = (p[1] << 1) + mask3;
	p[0] = (p[0] << 1) + mask2;
}

// p*q를 p에 저장
void GF_mul(uint p[4], uint q[4]) {

	uint r[4] = { 0, };

	for (int i = 0; i < 4; i++) {
		for (int j = 0; j < 32; j++) {

			uint mask = (q[i] >> j) & 1;   // q[i]의 j번째 비트 값

			uint s[4] = { p[0], p[1], p[2], p[3] };

			if (mask == 1) {
				for (int k = 0; k < (32 * (3 - i) + j); k++) {
					GF_xtime(s);
				}
			}

			else {
				s[0] = 0;
				s[1] = 0;
				s[2] = 0;
				s[3] = 0;
			}

			exclusive_or(r, r, s, 4, 4);
		}
	}

	p[0] = r[0];
	p[1] = r[1];
	p[2] = r[2];
	p[3] = r[3];

}

// msg[] (128비트의 배수 길이만 가능)
// msg_blocks : 128비트 블록의 개수
// H[]: GF(2^128)의 다항식 H = LEA(0, Key)를 입력으로 준비할 예정임
// tag[]: 128비트 출력
void GHASH(uint* msg, uint msg_blocks, uint H[4], uint tag[4]) {

	uint x[4];
	uint out[4] = { 0, };

	for (int i = 0; i < msg_blocks / 4; i++) {

		x[0] = msg[i * 4 + 0];
		x[1] = msg[i * 4 + 1];
		x[2] = msg[i * 4 + 2];
		x[3] = msg[i * 4 + 3];

		exclusive_or(out, out, x, 4, 4);
		GF_mul(out, H);

	}

	tag[0] = out[0];
	tag[1] = out[1];
	tag[2] = out[2];
	tag[3] = out[3];
}


// testvector from nist
//===============================================================================================================================

uint bitwise_flip(uint num) {
	uint flipped_num = 0;
	for (int j = 0; j < 32; j++) {
		if (num & (1 << j)) {
			flipped_num |= (1 << (31 - j));
		}
	}
	return flipped_num;
}

void bitwise_flip_128(uint array[4], uint fliped_array[4]) {



	fliped_array[0] = bitwise_flip(array[3]);
	fliped_array[1] = bitwise_flip(array[2]);
	fliped_array[2] = bitwise_flip(array[1]);
	fliped_array[3] = bitwise_flip(array[0]);

}



void testcase_2() {

	uint H[4] = { 0x66e94bd4, 0xef8a2c3b, 0x884cfa59, 0xca342b2e };
	uint flipped_H[4];
	bitwise_flip_128(H, flipped_H);

	uint A[4] = { 0, };
	uint flipped_A[4];
	bitwise_flip_128(A, flipped_A);

	uint C[4] = { 0x0388dace, 0x60b6a392, 0xf328c2b9, 0x71b2fe78 };
	uint flipped_C[4];
	bitwise_flip_128(C, flipped_C);

	uint len_A_plus_C[4] = { 0, 0, 0, 0x80 };
	uint flipped_len_A_plus_C[4];
	bitwise_flip_128(len_A_plus_C, flipped_len_A_plus_C);

	uint msg[12] = { flipped_A[0], flipped_A[1], flipped_A[2], flipped_A[3], flipped_C[0], flipped_C[1], flipped_C[2], flipped_C[3], flipped_len_A_plus_C[0], flipped_len_A_plus_C[1], flipped_len_A_plus_C[2], flipped_len_A_plus_C[3] };

	uint tag[4] = { 0, };
	uint flipped_tag[4] = { 0, };
	GHASH(msg, 12, flipped_H, flipped_tag);

	bitwise_flip_128(flipped_tag, tag);


	printf("tag is : %x%x%x%x\n", tag[0], tag[1], tag[2], tag[3]);


}

// txt 문자열을 hex로 바꿈. '7' -> 7, 'f' -> F 이런식
int ascii_to_hex(char ch)
{
	unsigned int num = (unsigned int)ch;
	if (num < 80)
		num = (ch <= '9') ? (ch - '0') : (ch - 'A' + 10);
	else if (num > 80)
		num = (ch <= '9') ? (ch - '0') : (ch - 'a' + 10);
	return num;
}



void testcase_10() {

	uint H[4] = { 0x466923ec, 0x9ae68221, 0x4f2c082b, 0xadb39249 };
	uint flipped_H[4];
	bitwise_flip_128(H, flipped_H);

	uint A[8] = { 0xfeedface, 0xdeadbeef, 0xfeedface, 0xdeadbeef, 0xabaddad2, 0, 0, 0 };
	uint A_1[4] = { A[0], A[1], A[2], A[3] };
	uint A_2[4] = { A[4], A[5], A[6], A[7] };
	uint flipped_A_1[4];
	uint flipped_A_2[4];
	bitwise_flip_128(A_1, flipped_A_1);
	bitwise_flip_128(A_2, flipped_A_2);
	uint flipped_A[8] = { flipped_A_1[0], flipped_A_1[1], flipped_A_1[2], flipped_A_1[3], flipped_A_2[0], flipped_A_2[1], flipped_A_2[2], flipped_A_2[3] };

	uint C[16] = { 0x3980ca0b, 0x3c00e841, 0xeb06fac4, 0x872a2757, 0x859e1cea, 0xa6efd984, 0x628593b4, 0x0ca1e19c, 0x7d773d00, 0xc144c525, 0xac619d18, 0xc84a3f47, 0x18e2448b, 0x2fe324d9, 0xccda2710, 0 };
	uint C_1[4] = { C[0], C[1], C[2], C[3] };
	uint C_2[4] = { C[4], C[5], C[6], C[7] };
	uint C_3[4] = { C[8], C[9], C[10], C[11] };
	uint C_4[4] = { C[12], C[13], C[14], C[15] };
	uint flipped_C_1[4];
	uint flipped_C_2[4];
	uint flipped_C_3[4];
	uint flipped_C_4[4];
	bitwise_flip_128(C_1, flipped_C_1);
	bitwise_flip_128(C_2, flipped_C_2);
	bitwise_flip_128(C_3, flipped_C_3);
	bitwise_flip_128(C_4, flipped_C_4);
	uint flipped_C[16] = { flipped_C_1[0], flipped_C_1[1], flipped_C_1[2], flipped_C_1[3], flipped_C_2[0], flipped_C_2[1], flipped_C_2[2], flipped_C_2[3], flipped_C_3[0], flipped_C_3[1], flipped_C_3[2], flipped_C_3[3], flipped_C_4[0], flipped_C_4[1], flipped_C_4[2], flipped_C_4[3] };


	uint len_A_plus_C[4] = { 0, 0xa0, 0, 0x1e0 };
	uint flipped_len_A_plus_C[4];
	bitwise_flip_128(len_A_plus_C, flipped_len_A_plus_C);

	uint msg[28] = { flipped_A[0], flipped_A[1], flipped_A[2], flipped_A[3], flipped_A[4], flipped_A[5], flipped_A[6], flipped_A[7], flipped_C[0], flipped_C[1], flipped_C[2], flipped_C[3], flipped_C[4], flipped_C[5], flipped_C[6], flipped_C[7], flipped_C[8], flipped_C[9], flipped_C[10], flipped_C[11], flipped_C[12], flipped_C[13], flipped_C[14], flipped_C[15], flipped_len_A_plus_C[0], flipped_len_A_plus_C[1], flipped_len_A_plus_C[2], flipped_len_A_plus_C[3] };

	uint tag[4] = { 0, };
	uint flipped_tag[4] = { 0, };
	GHASH(msg, 28, flipped_H, flipped_tag);

	bitwise_flip_128(flipped_tag, tag);


	printf("tag is : %x%x%x%x\n", tag[0], tag[1], tag[2], tag[3]);


}

#ifdef __cplusplus
}
#endif