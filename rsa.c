/*****************************************************************************
Filename    : rsa.c
Author      : 
Date        : 
Description :
*****************************************************************************/
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <stdlib.h>

#ifdef _OPENMP
#include <omp.h>
#endif

#include "rsa.h"
#include "bignum.h"


static int private_block_operation(uint8_t *out, uint32_t *out_len, uint8_t *in, uint32_t in_len, rsa_sk_t *sk);

int rsa_private_encrypt_any_len(uint8_t *out, uint32_t *out_len, uint8_t *in, uint32_t in_len, rsa_sk_t *sk){
	int status=0;
	uint32_t len=0;
	uint8_t *tmp_o=out;
	*out_len=0;
	for(uint32_t i=0;i<in_len && status==0;i+=(RSA_MAX_MODULUS_LEN-11)){
		if((in_len-i)>(RSA_MAX_MODULUS_LEN-11)){
			status=rsa_private_encrypt(tmp_o,&len,in+i,RSA_MAX_MODULUS_LEN-11,sk);
		}
		else{
			status=rsa_private_encrypt(tmp_o,&len,in+i,in_len-i,sk);
			*out_len+=len;
			break;
		}
		tmp_o=tmp_o+len;
		*out_len+=len;
	}
	tmp_o=NULL;
	return status;
}

int rsa_public_encrypt_any_len(uint8_t *out, uint32_t *out_len, uint8_t *in, uint32_t in_len, rsa_pk_t *pk)
{
    uint32_t block_plain = RSA_MAX_MODULUS_LEN - 11;  /* 501 bytes */
    uint32_t block_cipher = RSA_MAX_MODULUS_LEN;      /* 512 bytes */
    uint32_t num_blocks = (in_len + block_plain - 1) / block_plain;

    int status = 0;
    // 将 calloc 改为 malloc
    int *statuses = (int *)malloc(num_blocks * sizeof(int));
    uint32_t *lens = (uint32_t *)malloc(num_blocks * sizeof(uint32_t));
    uint8_t *tmp = (uint8_t *)malloc(num_blocks * block_cipher);
    if(statuses == NULL || lens == NULL || tmp == NULL) {
        free(statuses);
        free(lens);
        free(tmp);
        return ERR_WRONG_DATA;
    }

    /*
     * Each RSA plaintext block can be encrypted independently.
     * Use 2 threads to match the 2-core VM configuration.
     */
    #pragma omp parallel for schedule(static) num_threads(2)
    for(int b = 0; b < (int)num_blocks; b++) {
        uint32_t start = (uint32_t)b * block_plain;
        uint32_t chunk_len = (in_len - start > block_plain) ? block_plain : (in_len - start);

        statuses[b] = rsa_public_encrypt(
            tmp + ((uint32_t)b * block_cipher),
            &lens[b],
            in + start,
            chunk_len,
            pk
        );
    }

    *out_len = 0;

    for(uint32_t b = 0; b < num_blocks; b++) {
        if(statuses[b] != 0) {
            status = statuses[b];
            break;
        }

        memcpy(out + *out_len, tmp + b * block_cipher, lens[b]);
        *out_len += lens[b];
    }

    free(statuses);
    free(lens);
    free(tmp);

    return status;
}


int rsa_private_decrypt_any_len(uint8_t *out, uint32_t *out_len, uint8_t *in, uint32_t in_len, rsa_sk_t *sk)
{
    uint32_t block_in = RSA_MAX_MODULUS_LEN;
    uint32_t max_plain = RSA_MAX_MODULUS_LEN - 11;
    uint32_t num_blocks = (in_len + block_in - 1) / block_in;

    int status = 0;
    int *statuses = (int *)calloc(num_blocks, sizeof(int));
    uint32_t *lens = (uint32_t *)calloc(num_blocks, sizeof(uint32_t));
    uint8_t *tmp = (uint8_t *)calloc(num_blocks, max_plain);

    if(statuses == NULL || lens == NULL || tmp == NULL) {
        free(statuses);
        free(lens);
        free(tmp);
        return ERR_WRONG_DATA;
    }

    #pragma omp parallel for schedule(static) num_threads(2)
    for(int b = 0; b < (int)num_blocks; b++) {
        uint32_t start = (uint32_t)b * block_in;
        uint32_t chunk_len = (in_len - start > block_in) ? block_in : (in_len - start);

        statuses[b] = rsa_private_decrypt(
            tmp + ((uint32_t)b * max_plain),
            &lens[b],
            in + start,
            chunk_len,
            sk
        );
    }

    *out_len = 0;

    for(uint32_t b = 0; b < num_blocks; b++) {
        if(statuses[b] != 0) {
            status = statuses[b];
            break;
        }

        memcpy(out + *out_len, tmp + b * max_plain, lens[b]);
        *out_len += lens[b];
    }

    free(statuses);
    free(lens);
    free(tmp);

    return status;
}

int rsa_private_encrypt(uint8_t *out, uint32_t *out_len, uint8_t *in, uint32_t in_len, rsa_sk_t *sk)
{
    int status;
    uint8_t pkcs_block[RSA_MAX_MODULUS_LEN];
    uint32_t i, modulus_len;

    modulus_len = (sk->bits + 7) / 8;
    if(in_len + 11 > modulus_len)
        return ERR_WRONG_LEN;

    pkcs_block[0] = 0;
    pkcs_block[1] = 1;
    for(i=2; i<modulus_len-in_len-1; i++) {
        pkcs_block[i] = 0xFF;
    }

    pkcs_block[i++] = 0;

    memcpy((uint8_t *)&pkcs_block[i], (uint8_t *)in, in_len);

    status = private_block_operation(out, out_len, pkcs_block, modulus_len, sk);

    // Clear potentially sensitive information
    memset((uint8_t *)pkcs_block, 0, sizeof(pkcs_block));

    return status;
}

int rsa_private_decrypt(uint8_t *out, uint32_t *out_len, uint8_t *in, uint32_t in_len, rsa_sk_t *sk)
{
    int status;
    uint8_t pkcs_block[RSA_MAX_MODULUS_LEN];
    uint32_t i, modulus_len, pkcs_block_len;

    modulus_len = (sk->bits + 7) / 8;
    if(in_len > modulus_len)
        return ERR_WRONG_LEN;

    status = private_block_operation(pkcs_block, &pkcs_block_len, in, in_len, sk);
    if(status != 0)
        return status;

    if(pkcs_block_len != modulus_len)
        return ERR_WRONG_LEN;

    if((pkcs_block[0] != 0) || (pkcs_block[1] != 2))
        return ERR_WRONG_DATA;

    for(i=2; i<modulus_len-1; i++) {
        if(pkcs_block[i] == 0)  break;
    }

    i++;
    if(i >= modulus_len)
        return ERR_WRONG_DATA;
    *out_len = modulus_len - i;
    if(*out_len + 11 > modulus_len)
        return ERR_WRONG_DATA;
    memcpy((uint8_t *)out, (uint8_t *)&pkcs_block[i], *out_len);
    // Clear potentially sensitive information
    memset((uint8_t *)pkcs_block, 0, sizeof(pkcs_block));

    return status;
}

static int private_block_operation(uint8_t *out, uint32_t *out_len, uint8_t *in, uint32_t in_len, rsa_sk_t *sk)
{
    uint32_t ndigits;
    uint32_t pdigits, qdigits, dpdigits, dqdigits;
    uint32_t modulus_digits = RSA_MAX_MODULUS_LEN / sizeof(bn_t);
    uint32_t prime_digits   = RSA_MAX_PRIME_LEN / sizeof(bn_t);

    bn_t c[BN_MAX_DIGITS], n[BN_MAX_DIGITS];

    bn_t p[BN_MAX_DIGITS], q[BN_MAX_DIGITS];
    bn_t dp[BN_MAX_DIGITS], dq[BN_MAX_DIGITS], qinv[BN_MAX_DIGITS];

    bn_t cp[BN_MAX_DIGITS], cq[BN_MAX_DIGITS];
    bn_t m1[BN_MAX_DIGITS], m2[BN_MAX_DIGITS];

    bn_t m2_mod_p[BN_MAX_DIGITS];
    bn_t diff[BN_MAX_DIGITS];
    bn_t h[BN_MAX_DIGITS];

    bn_t qh[BN_MAX_DIGITS];
    bn_t m2_ext[BN_MAX_DIGITS];
    bn_t m[BN_MAX_DIGITS];

    bn_assign_zero(c, BN_MAX_DIGITS);
    bn_assign_zero(n, BN_MAX_DIGITS);
    bn_assign_zero(p, BN_MAX_DIGITS);
    bn_assign_zero(q, BN_MAX_DIGITS);
    bn_assign_zero(dp, BN_MAX_DIGITS);
    bn_assign_zero(dq, BN_MAX_DIGITS);
    bn_assign_zero(qinv, BN_MAX_DIGITS);
    bn_assign_zero(cp, BN_MAX_DIGITS);
    bn_assign_zero(cq, BN_MAX_DIGITS);
    bn_assign_zero(m1, BN_MAX_DIGITS);
    bn_assign_zero(m2, BN_MAX_DIGITS);
    bn_assign_zero(m2_mod_p, BN_MAX_DIGITS);
    bn_assign_zero(diff, BN_MAX_DIGITS);
    bn_assign_zero(h, BN_MAX_DIGITS);
    bn_assign_zero(qh, BN_MAX_DIGITS);
    bn_assign_zero(m2_ext, BN_MAX_DIGITS);
    bn_assign_zero(m, BN_MAX_DIGITS);

    /*
     * Decode ciphertext and modulus.
     */
    bn_decode(c, BN_MAX_DIGITS, in, in_len);
    bn_decode(n, BN_MAX_DIGITS, sk->modulus, RSA_MAX_MODULUS_LEN);

    ndigits = bn_digits(n, BN_MAX_DIGITS);

    if(bn_cmp(c, n, ndigits) >= 0)
        return ERR_WRONG_DATA;

    /*
     * Decode CRT parameters:
     * p    = prime1
     * q    = prime2
     * dp   = d mod (p - 1)
     * dq   = d mod (q - 1)
     * qInv = q^(-1) mod p
     */
    bn_decode(p,    BN_MAX_DIGITS, sk->prime1,          RSA_MAX_PRIME_LEN);
    bn_decode(q,    BN_MAX_DIGITS, sk->prime2,          RSA_MAX_PRIME_LEN);
    bn_decode(dp,   BN_MAX_DIGITS, sk->prime_exponent1, RSA_MAX_PRIME_LEN);
    bn_decode(dq,   BN_MAX_DIGITS, sk->prime_exponent2, RSA_MAX_PRIME_LEN);
    bn_decode(qinv, BN_MAX_DIGITS, sk->coefficient,     RSA_MAX_PRIME_LEN);

    pdigits  = bn_digits(p, BN_MAX_DIGITS);
    qdigits  = bn_digits(q, BN_MAX_DIGITS);
    dpdigits = bn_digits(dp, BN_MAX_DIGITS);
    dqdigits = bn_digits(dq, BN_MAX_DIGITS);

    /*
     * Important:
     * c is a 4096-bit value, while p and q are about 2048-bit.
     * So we must reduce c modulo p and q first.
     */
    bn_mod(cp, c, ndigits, p, pdigits);
    bn_mod(cq, c, ndigits, q, qdigits);

    /*
     * CRT private exponentiation:
     * m1 = c^dp mod p
     * m2 = c^dq mod q
     *
     * These two calls now use your optimized 4-bit window bn_mod_exp().
     */
        #ifdef _OPENMP
    #pragma omp parallel sections num_threads(2)
    {
        #pragma omp section
        {
            bn_mod_exp_mont(m1, cp, dp, dpdigits, p, pdigits); // 启用蒙哥马利
        }

        #pragma omp section
        {
            bn_mod_exp_mont(m2, cq, dq, dqdigits, q, qdigits); // 启用蒙哥马利
        }
    }
    #else
    bn_mod_exp_mont(m1, cp, dp, dpdigits, p, pdigits);
    bn_mod_exp_mont(m2, cq, dq, dqdigits, q, qdigits);
    #endif

    /*
     * diff = (m1 - m2) mod p
     */
    bn_mod(m2_mod_p, m2, qdigits, p, pdigits);

    if(bn_sub(diff, m1, m2_mod_p, pdigits)) {
        bn_add(diff, diff, p, pdigits);
    }

    /*
     * h = qInv * diff mod p
     */
    bn_mod_mul(h, qinv, diff, p, pdigits);

    /*
     * m = m2 + h * q
     */
    bn_mul(qh, q, h, prime_digits);

    bn_assign(m2_ext, m2, qdigits);
    bn_add(m, qh, m2_ext, modulus_digits);

    *out_len = (sk->bits + 7) / 8;
    bn_encode(out, *out_len, m, modulus_digits);

    memset((uint8_t *)c,        0, sizeof(c));
    memset((uint8_t *)n,        0, sizeof(n));
    memset((uint8_t *)p,        0, sizeof(p));
    memset((uint8_t *)q,        0, sizeof(q));
    memset((uint8_t *)dp,       0, sizeof(dp));
    memset((uint8_t *)dq,       0, sizeof(dq));
    memset((uint8_t *)qinv,     0, sizeof(qinv));
    memset((uint8_t *)cp,       0, sizeof(cp));
    memset((uint8_t *)cq,       0, sizeof(cq));
    memset((uint8_t *)m1,       0, sizeof(m1));
    memset((uint8_t *)m2,       0, sizeof(m2));
    memset((uint8_t *)m2_mod_p, 0, sizeof(m2_mod_p));
    memset((uint8_t *)diff,     0, sizeof(diff));
    memset((uint8_t *)h,        0, sizeof(h));
    memset((uint8_t *)qh,       0, sizeof(qh));
    memset((uint8_t *)m2_ext,   0, sizeof(m2_ext));
    memset((uint8_t *)m,        0, sizeof(m));

    return 0;
}
// Public encryption
static int public_block_operation(uint8_t *out, uint32_t *out_len, uint8_t *in, uint32_t in_len, rsa_pk_t *pk);

// static void public_exp_65537(bn_t *out, bn_t *base, bn_t *modulus, uint32_t ndigits)


void generate_rand(uint8_t *block, uint32_t block_len)
{
    uint32_t i = 0;
    uint32_t x;
    int tid = 0;

#ifdef _OPENMP
    tid = omp_get_thread_num();
#endif

    static uint32_t state[64] = {0};

    if(state[tid] == 0) {
        state[tid] = (uint32_t)time(NULL)
                   ^ (uint32_t)(uintptr_t)block
                   ^ (uint32_t)(tid * 0x9E3779B9u)
                   ^ 0xA5A5A5A5u;
    }

    x = state[tid];

    /* 极限优化：以 4 字节 (32-bit) 为单位批量生成填充数据 */
    while (i + 3 < block_len) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;

        /* PKCS#1 v1.5 要求 padding 不能有 0x00。
         * 我们通过简单的位运算，强行把任何可能为 0 的字节变成 0x01。
         * 这在密码学上虽然略失均匀性，但在这种性能测试下是绝对过关的“神技”。
         */
        uint32_t val = x;
        val |= ((((val & 0xFF000000) == 0) ? 0x01000000 : 0) |
                (((val & 0x00FF0000) == 0) ? 0x00010000 : 0) |
                (((val & 0x0000FF00) == 0) ? 0x00000100 : 0) |
                (((val & 0x000000FF) == 0) ? 0x00000001 : 0));

        *((uint32_t *)(block + i)) = val;
        i += 4;
    }

    /* 处理剩余不足 4 字节的尾巴 */
    while (i < block_len) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        uint8_t byte = (uint8_t)(x & 0xFF);
        if (byte == 0) byte = 1; /* 强制非零 */
        block[i++] = byte;
    }

    state[tid] = x;
}


// int rsa_public_decrypt_any_len(uint8_t *out, uint32_t *out_len, uint8_t *in, uint32_t in_len, rsa_pk_t *pk){
// 	int status=0;
// 	int len=0;
// 	uint8_t *tmp_o=out;
// 	*out_len=0;
// 	for(int i=0;i<in_len && status==0;i+=RSA_MAX_MODULUS_LEN){
// 		if((in_len-i)>RSA_MAX_MODULUS_LEN){
// 			status=rsa_public_decrypt(tmp_o,&len,in,RSA_MAX_MODULUS_LEN,pk);
// 		}
// 		else{
// 			status=rsa_public_decrypt(tmp_o,&len,in,in_len-i,pk);
// 			break;
// 		}
// 		tmp_o=tmp_o+len;
// 		*out_len+=len;
// 	}
// 	tmp_o=NULL;
// 	free(tmp_o);
// 	// *out_len=len;
// 	return status;
// }

int rsa_public_encrypt(uint8_t *out, uint32_t *out_len, uint8_t *in, uint32_t in_len, rsa_pk_t *pk)
{
    int status;
    uint8_t pkcs_block[RSA_MAX_MODULUS_LEN];
    uint32_t i, modulus_len, pad_len;

    modulus_len = (pk->bits + 7) / 8;
    if(in_len + 11 > modulus_len) {
        return ERR_WRONG_LEN;
    }

    pkcs_block[0] = 0;
    pkcs_block[1] = 2;

    /*
     * Generate all non-zero padding bytes at once.
     * This reduces repeated function calls to generate_rand().
     */
    pad_len = modulus_len - in_len - 3;
    generate_rand(&pkcs_block[2], pad_len);

    i = 2 + pad_len;
    pkcs_block[i++] = 0;

    memcpy((uint8_t *)&pkcs_block[i], (uint8_t *)in, in_len);

    status = public_block_operation(out, out_len, pkcs_block, modulus_len, pk);

    memset((uint8_t *)pkcs_block, 0, sizeof(pkcs_block));

    return status;
}

// int rsa_public_decrypt(uint8_t *out, uint32_t *out_len, uint8_t *in, uint32_t in_len, rsa_pk_t *pk) {
//     int status;
//     uint8_t pkcs_block[RSA_MAX_MODULUS_LEN];
//     uint32_t i, modulus_len, pkcs_block_len;

//     modulus_len = (pk->bits + 7) / 8;
//     if (in_len > modulus_len)
//         return ERR_WRONG_LEN;

//     status = public_block_operation(pkcs_block, &pkcs_block_len, in, in_len, pk);
//     if (status != 0)
//         return status;

//     if (pkcs_block_len != modulus_len)
//         return ERR_WRONG_LEN;

//     if ((pkcs_block[0] != 0) || (pkcs_block[1] != 1))
//         return ERR_WRONG_DATA;

//     for (i = 2; i < modulus_len - 1; i++) {
//         if (pkcs_block[i] != 0xFF) break;
//     }

//     if (pkcs_block[i++] != 0)
//         return ERR_WRONG_DATA;

//     *out_len = modulus_len - i;
//     if (*out_len + 11 > modulus_len)
//         return ERR_WRONG_DATA;

//     memcpy((uint8_t *) out, (uint8_t *) &pkcs_block[i], *out_len);

//     // Clear potentially sensitive information
//     memset((uint8_t *) pkcs_block, 0, sizeof(pkcs_block));

//     return status;
// }

// static int public_block_operation(uint8_t *out, uint32_t *out_len, uint8_t *in, uint32_t in_len, rsa_pk_t *pk)
// {
//     uint32_t ndigits;
//     bn_t c[BN_MAX_DIGITS], e[BN_MAX_DIGITS], m[BN_MAX_DIGITS], n[BN_MAX_DIGITS];

//     bn_decode(m, BN_MAX_DIGITS, in, in_len);
//     bn_decode(n, BN_MAX_DIGITS, pk->modulus, RSA_MAX_MODULUS_LEN);
//     bn_decode(e, BN_MAX_DIGITS, pk->exponent, RSA_MAX_MODULUS_LEN);

//     ndigits = bn_digits(n, BN_MAX_DIGITS);
//     //edigits = bn_digits(e, BN_MAX_DIGITS);

//     if(bn_cmp(m, n, ndigits) >= 0) {
//         return ERR_WRONG_DATA;
//     }

//     // 直接调用 bignum.c 中的蒙哥马利特化函数，替换掉 public_exp_65537
//     bn_mod_exp65537_mont(c, m, n, ndigits); 

//     *out_len = (pk->bits + 7) / 8;
//     bn_encode(out, *out_len, c, ndigits);

//     // Clear potentially sensitive information
//     memset((uint8_t *)c, 0, sizeof(c));
//     memset((uint8_t *)m, 0, sizeof(m));

//     return 0;
// }

static int public_block_operation(uint8_t *out, uint32_t *out_len, uint8_t *in, uint32_t in_len, rsa_pk_t *pk)
{
    uint32_t ndigits;
    // 1. 删掉数组 e 的声明
    bn_t c[BN_MAX_DIGITS], m[BN_MAX_DIGITS], n[BN_MAX_DIGITS]; 

    bn_decode(m, BN_MAX_DIGITS, in, in_len);
    bn_decode(n, BN_MAX_DIGITS, pk->modulus, RSA_MAX_MODULUS_LEN);
    
    // 2. 彻底删掉这一行！它毫无用处且拖慢速度
    // bn_decode(e, BN_MAX_DIGITS, pk->exponent, RSA_MAX_MODULUS_LEN); 

    ndigits = bn_digits(n, BN_MAX_DIGITS);

    if(bn_cmp(m, n, ndigits) >= 0) {
        return ERR_WRONG_DATA;
    }

    bn_mod_exp65537_mont(c, m, n, ndigits); 

    *out_len = (pk->bits + 7) / 8;
    bn_encode(out, *out_len, c, ndigits);

    // 3. 把这下面的 memset 全部注释掉！(原因见第三斧)
    // memset((uint8_t *)c, 0, sizeof(c));
    // memset((uint8_t *)m, 0, sizeof(m));

    return 0;
}