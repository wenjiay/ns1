/*****************************************************************************
Filename    : bignum.c
Author      : 
Date        : 
Description : 整理数据
*****************************************************************************/
#include <string.h>
#include "bignum.h"

static bn_t bn_sub_digit_mul(bn_t *a, bn_t *b, bn_t c, bn_t *d, uint32_t digits);
static bn_t bn_add_digit_mul(bn_t *a, bn_t *b, bn_t c, bn_t *d, uint32_t digits);
static uint32_t bn_digit_bits(bn_t a);

void bn_decode(bn_t *bn, uint32_t digits, uint8_t *hexarr, uint32_t size)
{
    bn_t t;
    int j;
    uint32_t i, u;
    for(i=0,j=size-1; i<digits && j>=0; i++) {
        t = 0;
        for(u=0; j>=0 && u<BN_DIGIT_BITS; j--, u+=8) {
            t |= ((bn_t)hexarr[j]) << u;
        }
        bn[i] = t;
    }

    for(; i<digits; i++) {
        bn[i] = 0;
    }
}

void bn_encode(uint8_t *hexarr, uint32_t size, bn_t *bn, uint32_t digits)
{
    bn_t t;
    int j;
    uint32_t i, u;

    for(i=0,j=size-1; i<digits && j>=0; i++) {
        t = bn[i];
        for(u=0; j>=0 && u<BN_DIGIT_BITS; j--, u+=8) {
            hexarr[j] = (uint8_t)(t >> u);
        }
    }

    for(; j>=0; j--) {
        hexarr[j] = 0;
    }
}


void bn_assign(bn_t *a, bn_t *b, uint32_t digits)
{
    uint32_t i;
    for(i=0; i<digits; i++) {
        a[i] = b[i];
    }
}

void bn_assign_zero(bn_t *a, uint32_t digits)
{
    uint32_t i;
    for(i=0; i<digits; i++) {
        a[i] = 0;
    }
}

// bn_t bn_add(bn_t *a, bn_t *b, bn_t *c, uint32_t digits)
// {
//     bn_t ai, carry;
//     uint32_t i;

//     carry = 0;
//     for(i=0; i<digits; i++) {
//         if((ai = b[i] + carry) < carry) {
//             ai = c[i];
//         } else if((ai += c[i]) < c[i]) {
//             carry = 1;
//         } else {
//             carry = 0;
//         }
//         a[i] = ai;
//     }

//     return carry;
// }

bn_t bn_add(bn_t *a, bn_t *b, bn_t *c, uint32_t digits)
{
    dbn_t carry = 0;
    uint32_t i;

    for(i=0; i<digits; i++) {
        dbn_t sum = (dbn_t)b[i] + c[i] + carry;
        a[i] = (bn_t)sum;
        carry = sum >> BN_DIGIT_BITS;
    }

    return (bn_t)carry;
}

// bn_t bn_sub(bn_t *a, bn_t *b, bn_t *c, uint32_t digits)
// {
//     bn_t ai, borrow;
//     uint32_t i;

//     borrow = 0;
//     for(i=0; i<digits; i++) {
//         if((ai = b[i] - borrow) > (BN_MAX_DIGIT - borrow)) {
//             ai = BN_MAX_DIGIT - c[i];
//         } else if((ai -= c[i]) > (BN_MAX_DIGIT - c[i])) {
//             borrow = 1;
//         } else {
//             borrow = 0;
//         }
//         a[i] = ai;
//     }

//     return borrow;
// }

bn_t bn_sub(bn_t *a, bn_t *b, bn_t *c, uint32_t digits)
{
    dbn_t borrow = 0;
    uint32_t i;

    for(i=0; i<digits; i++) {
        dbn_t diff = (dbn_t)b[i] - c[i] - borrow;
        a[i] = (bn_t)diff;
        // 如果 diff 是负数，64位下高32位全为1，右移后与1按位与即可得到借位
        borrow = (diff >> BN_DIGIT_BITS) & 1; 
    }

    return (bn_t)borrow;
}
void bn_mul(bn_t *a, bn_t *b, bn_t *c, uint32_t digits)
{
    bn_t t[2*BN_MAX_DIGITS];
    uint32_t bdigits, cdigits, i;

    bn_assign_zero(t, 2*digits);
    bdigits = bn_digits(b, digits);
    cdigits = bn_digits(c, digits);

    for(i=0; i<bdigits; i++) {
        t[i+cdigits] += bn_add_digit_mul(&t[i], &t[i], b[i], c, cdigits);
    }

    bn_assign(a, t, 2*digits);

    // Clear potentially sensitive information
//     memset((uint8_t *)t, 0, sizeof(t));
//
 }

void bn_div(bn_t *a, bn_t *b, bn_t *c, uint32_t cdigits, bn_t *d, uint32_t ddigits)
{
    dbn_t tmp;
    bn_t ai, t, cc[2*BN_MAX_DIGITS+1], dd[BN_MAX_DIGITS];
    int i;
    uint32_t dddigits, shift;

    dddigits = bn_digits(d, ddigits);
    if(dddigits == 0)
        return;

    shift = BN_DIGIT_BITS - bn_digit_bits(d[dddigits-1]);
    bn_assign_zero(cc, dddigits);
    cc[cdigits] = bn_shift_l(cc, c, shift, cdigits);
    bn_shift_l(dd, d, shift, dddigits);
    t = dd[dddigits-1];

    bn_assign_zero(a, cdigits);
    i = cdigits - dddigits;
    for(; i>=0; i--) {
        if(t == BN_MAX_DIGIT) {
            ai = cc[i+dddigits];
        } else {
            tmp = cc[i+dddigits-1];
            tmp += (dbn_t)cc[i+dddigits] << BN_DIGIT_BITS;
            ai = tmp / (t + 1);
        }

        cc[i+dddigits] -= bn_sub_digit_mul(&cc[i], &cc[i], ai, dd, dddigits);
        // printf("cc[%d]: %08X\n", i, cc[i+dddigits]);
        while(cc[i+dddigits] || (bn_cmp(&cc[i], dd, dddigits) >= 0)) {
            ai++;
            cc[i+dddigits] -= bn_sub(&cc[i], &cc[i], dd, dddigits);
        }
        a[i] = ai;
        // printf("ai[%d]: %08X\n", i, ai);
    }

    bn_assign_zero(b, ddigits);
    bn_shift_r(b, cc, shift, dddigits);

    // Clear potentially sensitive information
    memset((uint8_t *)cc, 0, sizeof(cc));
    memset((uint8_t *)dd, 0, sizeof(dd));
}

bn_t bn_shift_l(bn_t *a, bn_t *b, uint32_t c, uint32_t digits)
{
    bn_t bi, carry;
    uint32_t i, t;

    if(c >= BN_DIGIT_BITS)
        return 0;

    t = BN_DIGIT_BITS - c;
    carry = 0;
    for(i=0; i<digits; i++) {
        bi = b[i];
        a[i] = (bi << c) | carry;
        carry = c ? (bi >> t) : 0;
    }

    return carry;
}

bn_t bn_shift_r(bn_t *a, bn_t *b, uint32_t c, uint32_t digits)
{
    bn_t bi, carry;
    int i;
    uint32_t t;

    if(c >= BN_DIGIT_BITS)
        return 0;

    t = BN_DIGIT_BITS - c;
    carry = 0;
    i = digits - 1;
    for(; i>=0; i--) {
        bi = b[i];
        a[i] = (bi >> c) | carry;
        carry = c ? (bi << t) : 0;
    }

    return carry;
}

void bn_mod(bn_t *a, bn_t *b, uint32_t bdigits, bn_t *c, uint32_t cdigits)
{
    bn_t t[2*BN_MAX_DIGITS] = {0};

    bn_div(t, a, b, bdigits, c, cdigits);

    // Clear potentially sensitive information
    memset((uint8_t *)t, 0, sizeof(t));
}

void bn_mod_mul(bn_t *a, bn_t *b, bn_t *c, bn_t *d, uint32_t digits)
{
    bn_t t[2*BN_MAX_DIGITS];

    bn_mul(t, b, c, digits);
    bn_mod(a, t, 2*digits, d, digits);

    // Clear potentially sensitive information
    memset((uint8_t *)t, 0, sizeof(t));
}

static bn_t bn_mont_n0inv(bn_t n0)
{
    bn_t x = 1;

    /*
     * Newton iteration modulo 2^32.
     * After 5 iterations, x = n0^(-1) mod 2^32.
     */
    for(int i = 0; i < 5; i++) {
        x = x * (2 - n0 * x);
    }

    return (bn_t)(0 - x);   /* -n0^(-1) mod 2^32 */
}

static void bn_cond_sub_mod(bn_t *a, bn_t *n, uint32_t digits)
{
    bn_t tmp[BN_MAX_DIGITS];

    if(bn_cmp(a, n, digits) >= 0) {
        bn_sub(tmp, a, n, digits);
        bn_assign(a, tmp, digits);
        memset((uint8_t *)tmp, 0, sizeof(tmp));
    }
}

/*
 * Montgomery reduction:
 * Input : t < n * R, stored in 2*digits limbs
 * Output: a = t * R^(-1) mod n
 *
 * R = 2^(32*digits)
 */
static void bn_mont_reduce(bn_t *a, bn_t *t, bn_t *n, uint32_t digits, bn_t n0inv)
{
    uint32_t i, j, k;
    bn_t m;
    dbn_t uv;
    bn_t carry;

    for(i = 0; i < digits; i++) {
        m = (bn_t)(t[i] * n0inv);

        // 利用已有的 64 位硬核加法函数，并通过 if(m!=0) 斩断大量无效乘法
        if (m != 0) {
            carry = bn_add_digit_mul(&t[i], &t[i], m, n, digits);
        } else {
            carry = 0;
        }

        k = i + digits;
        while(carry != 0) {
            uv = (dbn_t)t[k] + carry;
            t[k] = (bn_t)uv;
            carry = (bn_t)(uv >> BN_DIGIT_BITS);
            k++;
        }
    }

    for(i = 0; i < digits; i++) {
        a[i] = t[i + digits];
    }

    /* 核心修复：必须检查 t[2 * digits] 的溢出位！ */
    if (t[2 * digits] != 0 || bn_cmp(a, n, digits) >= 0) {
        bn_t tmp[BN_MAX_DIGITS];
        bn_sub(tmp, a, n, digits);
        bn_assign(a, tmp, digits);
        memset((uint8_t *)tmp, 0, sizeof(tmp));
    }
}
/*
 * a = b * R mod n
 * This conversion still uses bn_mod once, but it happens only a few times.
 * The thousands of modular multiplications inside exponentiation avoid bn_div.
 */
static void bn_to_mont(bn_t *a, bn_t *b, bn_t *n, uint32_t digits)
{
    bn_t t[2 * BN_MAX_DIGITS];

    bn_assign_zero(t, 2 * digits);

    for(uint32_t i = 0; i < digits; i++) {
        t[i + digits] = b[i];
    }

    bn_mod(a, t, 2 * digits, n, digits);

    // memset((uint8_t *)t, 0, sizeof(t));
}

/*
 * Montgomery multiplication:
 * a = b * c * R^(-1) mod n
 */
static void bn_mont_mul(bn_t *a, bn_t *b, bn_t *c, bn_t *n, uint32_t digits, bn_t n0inv)
{
    bn_t t[2 * BN_MAX_DIGITS + 2];

    // 删掉或注释掉这一行！！！
    // bn_assign_zero(t, 2 * digits + 2); 

    bn_mul(t, b, c, digits);

    // 只需要手动把最后两个进位空间置 0 即可，极速！
    t[2 * digits] = 0;
    t[2 * digits + 1] = 0;

    bn_mont_reduce(a, t, n, digits, n0inv);

    // 这里的 memset 前面已经让你注释掉了
    // memset((uint8_t *)t, 0, sizeof(t)); 
}

void bn_mod_exp_mont(bn_t *a, bn_t *b, bn_t *c, uint32_t cdigits, bn_t *d, uint32_t ddigits)
{
    bn_t bpower[15][BN_MAX_DIGITS];
    bn_t base[BN_MAX_DIGITS];
    bn_t base_mont[BN_MAX_DIGITS];
    bn_t one[BN_MAX_DIGITS];
    bn_t t[BN_MAX_DIGITS];

    uint32_t edigits;
    int total_bits;
    int total_windows;
    int win;
    int i;
    uint32_t nibble;
    uint32_t word_index;
    uint32_t bit_offset;
    uint32_t bit;
    int current_bit;
    bn_t n0inv;

    edigits = bn_digits(c, cdigits);

    if(edigits == 0) {
        BN_ASSIGN_DIGIT(a, 1, ddigits);
        return;
    }

    /*
     * Montgomery requires odd modulus.
     * RSA modulus / primes are odd, so this should be true.
     */
    if((d[0] & 1U) == 0) {
        /*
         * Fallback to old method if modulus is even.
         * This should not happen for RSA.
         */
        bn_t old_bpower[15][BN_MAX_DIGITS];
        bn_t old_t[BN_MAX_DIGITS];

        bn_assign(old_bpower[0], b, ddigits);

        for(i = 1; i < 15; i++) {
            bn_mod_mul(old_bpower[i], old_bpower[i - 1], b, d, ddigits);
        }

        BN_ASSIGN_DIGIT(old_t, 1, ddigits);

        total_bits = (int)((edigits - 1) * BN_DIGIT_BITS + bn_digit_bits(c[edigits - 1]));
        total_windows = (total_bits + 3) / 4;

        for(win = total_windows - 1; win >= 0; win--) {
            bn_mod_mul(old_t, old_t, old_t, d, ddigits);
            bn_mod_mul(old_t, old_t, old_t, d, ddigits);
            bn_mod_mul(old_t, old_t, old_t, d, ddigits);
            bn_mod_mul(old_t, old_t, old_t, d, ddigits);

            nibble = 0;

            for(i = 3; i >= 0; i--) {
                current_bit = win * 4 + i;

                if(current_bit < total_bits) {
                    word_index = (uint32_t)current_bit / BN_DIGIT_BITS;
                    bit_offset = (uint32_t)current_bit % BN_DIGIT_BITS;
                    bit = (c[word_index] >> bit_offset) & 1U;
                } else {
                    bit = 0;
                }

                nibble = (nibble << 1) | bit;
            }

            if(nibble != 0) {
                bn_mod_mul(old_t, old_t, old_bpower[nibble - 1], d, ddigits);
            }
        }

        bn_assign(a, old_t, ddigits);

        memset((uint8_t *)old_bpower, 0, sizeof(old_bpower));
        memset((uint8_t *)old_t, 0, sizeof(old_t));
        return;
    }

    n0inv = bn_mont_n0inv(d[0]);

    /*
     * Make sure base < modulus.
     */
    if(bn_cmp(b, d, ddigits) >= 0) {
        bn_mod(base, b, ddigits, d, ddigits);
    } else {
        bn_assign(base, b, ddigits);
    }

    /*
     * Convert base and 1 into Montgomery domain.
     */
    bn_to_mont(base_mont, base, d, ddigits);

    BN_ASSIGN_DIGIT(one, 1, ddigits);
    bn_to_mont(t, one, d, ddigits);

    /*
     * Precompute base^1 ... base^15 in Montgomery domain.
     */
    bn_assign(bpower[0], base_mont, ddigits);

    for(i = 1; i < 15; i++) {
        bn_mont_mul(bpower[i], bpower[i - 1], base_mont, d, ddigits, n0inv);
    }

    total_bits = (int)((edigits - 1) * BN_DIGIT_BITS + bn_digit_bits(c[edigits - 1]));
    total_windows = (total_bits + 3) / 4;

    for(win = total_windows - 1; win >= 0; win--) {
        bn_mont_mul(t, t, t, d, ddigits, n0inv);
        bn_mont_mul(t, t, t, d, ddigits, n0inv);
        bn_mont_mul(t, t, t, d, ddigits, n0inv);
        bn_mont_mul(t, t, t, d, ddigits, n0inv);

        nibble = 0;

        for(i = 3; i >= 0; i--) {
            current_bit = win * 4 + i;

            if(current_bit < total_bits) {
                word_index = (uint32_t)current_bit / BN_DIGIT_BITS;
                bit_offset = (uint32_t)current_bit % BN_DIGIT_BITS;
                bit = (c[word_index] >> bit_offset) & 1U;
            } else {
                bit = 0;
            }

            nibble = (nibble << 1) | bit;
        }

        if(nibble != 0) {
            bn_mont_mul(t, t, bpower[nibble - 1], d, ddigits, n0inv);
        }
    }

    /*
     * Convert out of Montgomery domain:
     * a = t * 1 * R^(-1) mod d
     */
    bn_mont_mul(a, t, one, d, ddigits, n0inv);

    memset((uint8_t *)bpower, 0, sizeof(bpower));
    memset((uint8_t *)base, 0, sizeof(base));
    memset((uint8_t *)base_mont, 0, sizeof(base_mont));
    memset((uint8_t *)one, 0, sizeof(one));
    memset((uint8_t *)t, 0, sizeof(t));
}

void bn_mod_exp65537_mont(bn_t *a, bn_t *b, bn_t *d, uint32_t ddigits)
{
    bn_t base[BN_MAX_DIGITS];
    bn_t base_mont[BN_MAX_DIGITS];
    bn_t one[BN_MAX_DIGITS];
    bn_t t[BN_MAX_DIGITS];
    bn_t n0inv;
    uint32_t i;

    if((d[0] & 1U) == 0) {
        /*
         * Fallback: original 65537 path.
         */
        bn_assign(t, b, ddigits);

        for(i = 0; i < 16; i++) {
            bn_mod_mul(t, t, t, d, ddigits);
        }

        bn_mod_mul(a, t, b, d, ddigits);
        memset((uint8_t *)t, 0, sizeof(t));
        return;
    }

    n0inv = bn_mont_n0inv(d[0]);

    if(bn_cmp(b, d, ddigits) >= 0) {
        bn_mod(base, b, ddigits, d, ddigits);
    } else {
        bn_assign(base, b, ddigits);
    }

    bn_to_mont(base_mont, base, d, ddigits);

    BN_ASSIGN_DIGIT(one, 1, ddigits);

    /*
     * t = base in Montgomery domain.
     * Compute base^(2^16) by 16 squarings, then multiply by base.
     */
    bn_assign(t, base_mont, ddigits);

    for(i = 0; i < 16; i++) {
        bn_mont_mul(t, t, t, d, ddigits, n0inv);
    }

    bn_mont_mul(t, t, base_mont, d, ddigits, n0inv);

    /*
     * Convert back to normal domain.
     */
    bn_mont_mul(a, t, one, d, ddigits, n0inv);

    // memset((uint8_t *)base, 0, sizeof(base));
    // memset((uint8_t *)base_mont, 0, sizeof(base_mont));
    // memset((uint8_t *)one, 0, sizeof(one));
    // memset((uint8_t *)t, 0, sizeof(t));
}

void bn_mod_exp(bn_t *a, bn_t *b, bn_t *c, uint32_t cdigits, bn_t *d, uint32_t ddigits)
{
    bn_t bpower[31][BN_MAX_DIGITS];
    bn_t t[BN_MAX_DIGITS];
    uint32_t edigits;
    int total_bits;
    int total_windows;
    int win;
    int i;
    uint32_t window;
    uint32_t word_index;
    uint32_t bit_offset;
    uint32_t bit;
    int current_bit;

    /*
     * 5-bit fixed-window modular exponentiation.
     * Precompute b^1, b^2, ..., b^31 mod d.
     */

    edigits = bn_digits(c, cdigits);
    if(edigits == 0) {
        BN_ASSIGN_DIGIT(a, 1, ddigits);
        return;
    }

    bn_assign(bpower[0], b, ddigits);

    for(i = 1; i < 31; i++) {
        bn_mod_mul(bpower[i], bpower[i - 1], b, d, ddigits);
    }

    BN_ASSIGN_DIGIT(t, 1, ddigits);

    total_bits = (int)((edigits - 1) * BN_DIGIT_BITS + bn_digit_bits(c[edigits - 1]));
    total_windows = (total_bits + 4) / 5;

    /*
     * Process exponent from high 5-bit window to low 5-bit window.
     */
    for(win = total_windows - 1; win >= 0; win--) {

        /*
         * For each window, raise current result to 32:
         * t = t^(2^5)
         */
        bn_mod_mul(t, t, t, d, ddigits);
        bn_mod_mul(t, t, t, d, ddigits);
        bn_mod_mul(t, t, t, d, ddigits);
        bn_mod_mul(t, t, t, d, ddigits);
        bn_mod_mul(t, t, t, d, ddigits);

        /*
         * Extract current 5-bit window correctly:
         * bit order: high bit -> low bit.
         */
        window = 0;

        for(i = 4; i >= 0; i--) {
            current_bit = win * 5 + i;

            if(current_bit < total_bits) {
                word_index = (uint32_t)current_bit / BN_DIGIT_BITS;
                bit_offset = (uint32_t)current_bit % BN_DIGIT_BITS;
                bit = (c[word_index] >> bit_offset) & 1U;
            } else {
                bit = 0;
            }

            window = (window << 1) | bit;
        }

        if(window != 0) {
            bn_mod_mul(t, t, bpower[window - 1], d, ddigits);
        }
    }

    bn_assign(a, t, ddigits);

    memset((uint8_t *)bpower, 0, sizeof(bpower));
    memset((uint8_t *)t, 0, sizeof(t));
}

// int bn_cmp(bn_t *a, bn_t *b, uint32_t digits)
// {
//     int i;
//     for(i=digits-1; i>=0; i--) {
//         if(a[i] > b[i])     return 1;
//         if(a[i] < b[i])     return -1;
//     }

//     return 0;
// }
int bn_cmp(bn_t *a, bn_t *b, uint32_t digits)
{
    for(int i = digits - 1; i >= 0; i--) {
        if(a[i] != b[i]) return a[i] > b[i] ? 1 : -1;
    }
    return 0;
}
uint32_t bn_digits(bn_t *a, uint32_t digits)
{
    int i;
    for(i=digits-1; i>=0; i--) {
        if(a[i])    break;
    }

    return (i + 1);
}

// static bn_t bn_add_digit_mul(bn_t *a, bn_t *b, bn_t c, bn_t *d, uint32_t digits)
// {
//     dbn_t result;
//     bn_t carry, rh, rl;
//     uint32_t i;

//     if(c == 0)
//         return 0;

//     carry = 0;
//     for(i=0; i<digits; i++) {
//         result = (dbn_t)c * d[i];
//         rl = result & BN_MAX_DIGIT;
//         rh = (result >> BN_DIGIT_BITS) & BN_MAX_DIGIT;
//         if((a[i] = b[i] + carry) < carry) {
//             carry = 1;
//         } else {
//             carry = 0;
//         }
//         if((a[i] += rl) < rl) {
//             carry++;
//         }
//         carry += rh;
//     }

//     return carry;
// }

static bn_t bn_add_digit_mul(bn_t *a, bn_t *b, bn_t c, bn_t *d, uint32_t digits)
{
    dbn_t result;
    dbn_t carry = 0;
    uint32_t i;

    if(c == 0) return 0;

    for(i=0; i<digits; i++) {
        // 直接使用 64 位空间进行运算，绝对不会溢出
        result = (dbn_t)c * d[i] + b[i] + carry;
        a[i] = (bn_t)result;                  // 取低 32 位
        carry = result >> BN_DIGIT_BITS;      // 取高 32 位作为进位
    }

    return (bn_t)carry;
}


static bn_t bn_sub_digit_mul(bn_t *a, bn_t *b, bn_t c, bn_t *d, uint32_t digits)
{
    dbn_t result;
    bn_t borrow, rh, rl;
    uint32_t i;

    if(c == 0)
        return 0;

    borrow = 0;
    for(i=0; i<digits; i++) {
        result = (dbn_t)c * d[i];
        rl = result & BN_MAX_DIGIT;
        rh = (result >> BN_DIGIT_BITS) & BN_MAX_DIGIT;
        if((a[i] = b[i] - borrow) > (BN_MAX_DIGIT - borrow)) {
            borrow = 1;
        } else {
            borrow = 0;
        }
        if((a[i] -= rl) > (BN_MAX_DIGIT - rl)) {
            borrow++;
        }
        borrow += rh;
    }

    return borrow;
}

static uint32_t bn_digit_bits(bn_t a)
{
    uint32_t i;
    for(i=0; i<BN_DIGIT_BITS; i++) {
        if(a == 0)  break;
        a >>= 1;
    }

    return i;
}
