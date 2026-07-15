#include "lea.h"

#ifdef __cplusplus
extern "C"
{
#endif

uint32_t delta[8] = {0xc3efe9db, 0x44626b02, 0x79e27c8a, 0x78df30ec, 0x715ea49e, 0xc785da0a, 0xe04ef22a, 0xe5c40957};

uint32_t endian_correction(uint32_t n) {
    return ((n & 0xFF) << 24) |
        ((n & 0xFF00) << 8) |
        ((n & 0xFF0000) >> 8) |
        ((n & 0xFF000000) >> 24);
}








// 250204 원희정 : 입력파라미터 key[8] -> fliped_key[8] 로 수정
void lea_key_schedule_(uint32_t fliped_key[8], uint32_t r_key[RK][6], int key_size)
{
    
    // 250204 원희정 : 키스케줄 수행 전 입력 키의 엔디안을 전환해주는 작업 추가
    uint32_t key[8] = { 0, };

    key[0] = endian_correction(fliped_key[0]);
    key[1] = endian_correction(fliped_key[1]);
    key[2] = endian_correction(fliped_key[2]);
    key[3] = endian_correction(fliped_key[3]);
    key[4] = endian_correction(fliped_key[4]);
    key[5] = endian_correction(fliped_key[5]);
    key[6] = endian_correction(fliped_key[6]);
    key[7] = endian_correction(fliped_key[7]);
    //////////////////    
        
    
    if (key_size == 128)
    {
        int i;
        uint32_t T[4];

        T[0] = key[0];
        T[1] = key[1];
        T[2] = key[2];
        T[3] = key[3];

        for (i = 0; i < 24; i++)
        {

            T[0] = ROL((T[0] + ROL(delta[i % 4], i)), 1);
            T[1] = ROL((T[1] + ROL(delta[i % 4], (i + 1))), 3);
            T[2] = ROL((T[2] + ROL(delta[i % 4], (i + 2))), 6);
            T[3] = ROL((T[3] + ROL(delta[i % 4], (i + 3))), 11);

            r_key[i][0] = T[0];
            r_key[i][1] = T[1];
            r_key[i][2] = T[2];
            r_key[i][3] = T[1];
            r_key[i][4] = T[3];
            r_key[i][5] = T[1];
        }
    }
    else if (key_size == 192)
    {
        int i;
        uint32_t T[6];
        T[0] = key[0];
        T[1] = key[1];
        T[2] = key[2];
        T[3] = key[3];
        T[4] = key[4];
        T[5] = key[5];

        for (i = 0; i < 28; i++)
        {

            T[0] = ROL((T[0] + ROL(delta[i % 6], i)), 1);
            T[1] = ROL((T[1] + ROL(delta[i % 6], (i + 1))), 3);
            T[2] = ROL((T[2] + ROL(delta[i % 6], (i + 2))), 6);
            T[3] = ROL((T[3] + ROL(delta[i % 6], (i + 3))), 11);
            T[4] = ROL((T[4] + ROL(delta[i % 6], (i + 4))), 13);
            T[5] = ROL((T[5] + ROL(delta[i % 6], (i + 5))), 17);

            r_key[i][0] = T[0];
            r_key[i][1] = T[1];
            r_key[i][2] = T[2];
            r_key[i][3] = T[3];
            r_key[i][4] = T[4];
            r_key[i][5] = T[5];
        }
    }
    else if (key_size == 256)
    {
        int i;
        uint32_t T[8];

        T[0] = key[0];
        T[1] = key[1];
        T[2] = key[2];
        T[3] = key[3];
        T[4] = key[4];
        T[5] = key[5];
        T[6] = key[6];
        T[7] = key[7];

        for (i = 0; i < 32; i++)
        {

            T[(6 * i) % 8] = ROL((T[(6 * i) % 8] + ROL(delta[i % 8], i)), 1);
            T[(6 * i + 1) % 8] = ROL((T[(6 * i + 1) % 8] + ROL(delta[i % 8], (i + 1))), 3);
            T[(6 * i + 2) % 8] = ROL((T[(6 * i + 2) % 8] + ROL(delta[i % 8], (i + 2))), 6);
            T[(6 * i + 3) % 8] = ROL((T[(6 * i + 3) % 8] + ROL(delta[i % 8], (i + 3))), 11);
            T[(6 * i + 4) % 8] = ROL((T[(6 * i + 4) % 8] + ROL(delta[i % 8], (i + 4))), 13);
            T[(6 * i + 5) % 8] = ROL((T[(6 * i + 5) % 8] + ROL(delta[i % 8], (i + 5))), 17);

            r_key[i][0] = T[(6 * i) % 8];
            r_key[i][1] = T[(6 * i + 1) % 8];
            r_key[i][2] = T[(6 * i + 2) % 8];
            r_key[i][3] = T[(6 * i + 3) % 8];
            r_key[i][4] = T[(6 * i + 4) % 8];
            r_key[i][5] = T[(6 * i + 5) % 8];
        }
    }
    else
    {
        printf("Please enter the correct size of the key");
    }
}

// 250204 원희정 : 입력파라미터 plaintext[4] -> fliped_plaintext[4] 로 수정
// 암호화 수행 전 엔디안 변환, 암호화 수행 후 엔디안 변환이 한번씩 추가됨(lea의 규격 특성상 엔디안 변환이 필요함)
void lea_encryption_(uint32_t fliped_plaintext[4], uint32_t r_key[RK][6], uint32_t ciphertext[4], int key_size)
{
    // 250204 원희정 : 암호화 수행 전 입력 평문의 엔디안을 전환하는 작업 추가
        uint32_t plaintext[4] = { 0, };

        plaintext[0] = endian_correction(fliped_plaintext[0]);
        plaintext[1] = endian_correction(fliped_plaintext[1]);
        plaintext[2] = endian_correction(fliped_plaintext[2]);
        plaintext[3] = endian_correction(fliped_plaintext[3]);
    ////////////////

    if (key_size == 128)
    {
        int i;
        uint32_t X[25][4] = {
            0,
        };
        X[0][0] = plaintext[0];
        X[0][1] = plaintext[1];
        X[0][2] = plaintext[2];
        X[0][3] = plaintext[3];

        for (i = 0; i < 24; i++)
        {
            X[i + 1][0] = ROL(((X[i][0] ^ r_key[i][0]) + (X[i][1] ^ r_key[i][1])), 9);
            X[i + 1][1] = ROR(((X[i][1] ^ r_key[i][2]) + (X[i][2] ^ r_key[i][3])), 5);
            X[i + 1][2] = ROR(((X[i][2] ^ r_key[i][4]) + (X[i][3] ^ r_key[i][5])), 3);
            X[i + 1][3] = X[i][0];
        }

        // 250204 원희정 : 암호문을 반환하기 전에 엔디안을 전환하는 작업 추가
        /*
        ciphertext[0] = X[24][0];
        ciphertext[1] = X[24][1];
        ciphertext[2] = X[24][2];
        ciphertext[3] = X[24][3];
        */
        ciphertext[0] = endian_correction(X[24][0]);
        ciphertext[1] = endian_correction(X[24][1]);
        ciphertext[2] = endian_correction(X[24][2]);
        ciphertext[3] = endian_correction(X[24][3]);
        //////////////////
    }
    else if (key_size == 192)
    {
        int i;

        uint32_t X[29][4] = {
            0,
        };
        X[0][0] = plaintext[0];
        X[0][1] = plaintext[1];
        X[0][2] = plaintext[2];
        X[0][3] = plaintext[3];

        for (i = 0; i < 28; i++)
        {
            X[i + 1][0] = ROL(((X[i][0] ^ r_key[i][0]) + (X[i][1] ^ r_key[i][1])), 9);
            X[i + 1][1] = ROR(((X[i][1] ^ r_key[i][2]) + (X[i][2] ^ r_key[i][3])), 5);
            X[i + 1][2] = ROR(((X[i][2] ^ r_key[i][4]) + (X[i][3] ^ r_key[i][5])), 3);
            X[i + 1][3] = X[i][0];
        }

        // 250204 원희정 : 암호문을 반환하기 전에 엔디안을 전환하는 작업 추가
        /*
        ciphertext[0] = X[28][0];
        ciphertext[1] = X[28][1];
        ciphertext[2] = X[28][2];
        ciphertext[3] = X[28][3];
        */

        ciphertext[0] = endian_correction(X[28][0]);
        ciphertext[1] = endian_correction(X[28][1]);
        ciphertext[2] = endian_correction(X[28][2]);
        ciphertext[3] = endian_correction(X[28][3]);
        //////////////////
    }

    else if (key_size == 256)
    {

        int i;
        uint32_t X[33][4] = {
            0,
        };

        X[0][0] = plaintext[0];
        X[0][1] = plaintext[1];
        X[0][2] = plaintext[2];
        X[0][3] = plaintext[3];

        for (i = 0; i < 32; i++)
        {
            X[i + 1][0] = ROL(((X[i][0] ^ r_key[i][0]) + (X[i][1] ^ r_key[i][1])), 9);
            X[i + 1][1] = ROR(((X[i][1] ^ r_key[i][2]) + (X[i][2] ^ r_key[i][3])), 5);
            X[i + 1][2] = ROR(((X[i][2] ^ r_key[i][4]) + (X[i][3] ^ r_key[i][5])), 3);
            X[i + 1][3] = X[i][0];
        }
        
        // 250204 원희정 : 암호문을 반환하기 전에 엔디안을 전환하는 작업 추가
        /*
        ciphertext[0] = X[32][0];
        ciphertext[1] = X[32][1];
        ciphertext[2] = X[32][2];
        ciphertext[3] = X[32][3];
        */

        ciphertext[0] = endian_correction(X[32][0]);
        ciphertext[1] = endian_correction(X[32][1]);
        ciphertext[2] = endian_correction(X[32][2]);
        ciphertext[3] = endian_correction(X[32][3]);
        //////////////////
    }
    else
    {
        printf("Please enter the correct size of the key");
    }
}

#ifdef __cplusplus
}
#endif