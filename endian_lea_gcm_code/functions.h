#pragma once
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned int uint;

#ifdef __cplusplus
extern "C"
{
#endif

	void show_int_hex(uint *x, int len);

	void rightmost(uint *out, uint *x, int x_len, int a);
	void leftmost(uint *out, uint *x, int a);

	void add_one(uint *x, int x_len);

	void exclusive_or(uint *out, uint *x, uint *y, int x_len, int y_len);
	// out에 x의 x_len길이만큼 저장 뒤 y의 y_len길이만큼을 바로 뒤에 붙임
	void connection(uint *out, uint *x, uint *y, int x_len, int y_len);
	void zero_padding(uint *out, uint *x, int x_len, int len);

	// little endian : {1,2,3,4}는 x^24 + x^17 + (x^9 + x^8) + x^4
	void GF_xtime(uint p[4]);

	// p*q를 p에 저장
	void GF_mul(uint p[4], uint q[4]);

	// msg[] (128비트의 배수 길이만 가능)
	// msg_blocks : 128비트 블록의 개수
	// H[]: GF(2^128)의 다항식 H = LEA(0, Key)를 입력으로 준비할 예정임
	// tag[]: 128비트 출력
	void GHASH(uint *msg, uint msg_blocks, uint H[4], uint tag[4]);

	// testvector from nist
	//===============================================================================================================================

	uint bitwise_flip(uint num);

	void bitwise_flip_128(uint array[4], uint fliped_array[4]);

	void testcase_2();

	// txt 문자열을 hex로 바꿈. '7' -> 7, 'f' -> F 이런식
	int ascii_to_hex(char ch);

	void testcase_10();

	//=============================================================================================================================

#ifdef __cplusplus
}
#endif