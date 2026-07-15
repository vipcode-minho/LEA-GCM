#pragma once 
#include <cstdlib>
#include <cstdio>
#include <cstdint>

#include "lea.h"


#ifdef __cplusplus
extern "C"
{
#endif

void ctr_drbg( int r);
void ctr_drbg_0(int r, uint32_t *return_buffer, size_t returned);
void ctr_drbg_update(uint32_t *provided_data, kmu_drbg_state **drbg_state);
void ctr_drbg_instantiation(uint32_t *entropyinput, uint32_t *personalization, kmu_drbg_state **drbg_state);
void ctr_drbg_reseed(uint32_t *entropyinput, uint32_t *additional, kmu_drbg_state **drbg_state);
void ctr_drbg_generate(uint32_t *returned_bits, uint32_t *additional,kmu_drbg_state **drbg_state);

#ifdef __cplusplus
}
#endif
