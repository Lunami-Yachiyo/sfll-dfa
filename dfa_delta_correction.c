#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>

/* Only for the complete 16-sample experiment with Secret Pattern hidden.
 * These constants are publicly known/recovered from that dataset;
 * do NOT assume them for other plaintexts, keys or samples.
 */
/*
#define CT_L        UINT16_C(0xA39F)
#define CT_R        UINT16_C(0x10FE)
#define K31         UINT16_C(0x7FBE)
#define X29         UINT16_C(0xF96E)
*/
#define S31_NORMAL  UINT16_C(1)

#include "dfa_delta_correction.h"

static uint16_t rotl16(uint16_t x, unsigned n) {
    return (uint16_t)(((uint32_t)x << n) | ((uint32_t)x >> (16u - n)));
}

static uint16_t round_func(uint16_t x) {
    return (uint16_t)((x & rotl16(x, 5)) ^ rotl16(x, 1));
}

/* Exactly four input deltas. If ambiguous or inconsistent, return ok=false. */
DeltaCorrection correct_deltas(uint16_t d2, uint16_t d3,
                                uint16_t d4, uint16_t d5,
                                uint16_t CT_L, uint16_t CT_R,
                                uint16_t K31, uint16_t X29) {
    DeltaCorrection r = {0};
    r.fault_pos = -1;
    r.delta2 = d2; r.delta3 = d3; r.delta4 = d4; r.delta5 = d5;

    /* Make sure the four delta values use the same convention as dfa_k30. */
    uint16_t x30_no_sfll = (uint16_t)(CT_L ^ round_func(CT_R) ^ K31);
    uint16_t fcl = (uint16_t)(CT_L ^ d5);
    uint16_t fcr = (uint16_t)(CT_R ^ d4);
    uint16_t fx30_no_sfll = (uint16_t)(fcl ^ round_func(fcr) ^ K31);
    uint16_t raw_d2_check = (uint16_t)(d4 ^ round_func(x30_no_sfll)
                                         ^ round_func(fx30_no_sfll));
    uint16_t raw_d3_check = (uint16_t)(d5 ^ round_func(CT_R)
                                         ^ round_func(fcr));
    if (raw_d2_check != d2 || raw_d3_check != d3) return r;

    /* The bit-0-ignored d3 should identify the injection position. */
    int pos = -1, pos_matches = 0;
    uint16_t d3_model = 0;
    for (int i = 0; i < 16; ++i) {
        uint16_t expected = (uint16_t)(round_func(X29)
                           ^ round_func((uint16_t)(X29 ^ (UINT16_C(1) << i))));
        if (((uint16_t)(d3 ^ expected) & UINT16_C(0xFFFE)) == 0) {
            pos = i;
            d3_model = expected;
            ++pos_matches;
        }
    }
    if (pos_matches != 1) return r;

    uint16_t xt = (uint16_t)(x30_no_sfll ^ S31_NORMAL);
    uint16_t corrected_d2 = 0, xf = 0;
    int sfault = -1, matches = 0;
    for (int s = 0; s < 2; ++s) {
        uint16_t test_xf = (uint16_t)(fx30_no_sfll ^ (uint16_t)s);
        uint16_t test_d2 = (uint16_t)(d4 ^ round_func(xt)
                                         ^ round_func(test_xf));
        uint16_t expected_bit = (uint16_t)(UINT16_C(1) << pos);
        if (((uint16_t)(test_d2 ^ expected_bit) & UINT16_C(0xFFFE)) == 0) {
            corrected_d2 = test_d2;
            xf = test_xf;
            sfault = s;
            ++matches;
        }
    }
    if (matches != 1) return r;

    r.ok = true;
    r.fault_pos = pos;
    r.delta2_after_r31 = corrected_d2;
    r.delta2 = (uint16_t)(UINT16_C(1) << pos);
    r.delta3 = d3_model;
    /* d4, d5 are measured ciphertext differences: keep unchanged. */
    r.x30_true = xt;
    r.x30_fault = xf;
    r.s31_fault = (uint8_t)sfault;
    r.extra30 = (uint8_t)(corrected_d2 ^ (UINT16_C(1) << pos));
    r.extra3 = (uint8_t)(d3 ^ d3_model);
    return r;
}

#ifdef DFA_DEMO
int main(void) {
    const uint16_t raw[16][4] = {
        {0x0021,0x0022,0x0445,0x0C48}, {0x0002,0x0047,0x0889,0x09F4},
        {0x0004,0x000D,0x0113,0x0349}, {0x0009,0x0119,0x2322,0x641B},
        {0x0012,0x0030,0x0442,0x0CF6}, {0x0023,0x0040,0x08E3,0x0145},
        {0x0043,0x08C0,0x1102,0x3B86}, {0x0080,0x1181,0x1201,0x27A1},
        {0x0100,0x2301,0x2407,0x6FED}, {0x0203,0x4400,0x0A0B,0x5A75},
        {0x0400,0x8C01,0x9C12,0x2866}, {0x0801,0x1801,0x3800,0x7007},
        {0x1001,0x2003,0x7002,0xD049}, {0x2001,0x6005,0xC006,0xE0D2},
        {0x4003,0x8008,0xC10A,0x024F}, {0x8000,0x0000,0x8000,0x0011}
    };
    for (int i=0; i<16; ++i) {
        DeltaCorrection r = correct_deltas(raw[i][0], raw[i][1],
                                           raw[i][2], raw[i][3]);
        if (!r.ok) { printf("sample %d: unresolved\n", i); continue; }
        printf("sample %2d: pos=%2d corrected=%04X %04X %04X %04X "
               "post_r31_d2=%04X S31_fault=%d E30=%d\n",
               i, r.fault_pos, r.delta2, r.delta3, r.delta4, r.delta5,
               r.delta2_after_r31, r.s31_fault, r.extra30);
    }
    return 0;
}
#endif
