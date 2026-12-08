#include "recover_x28_from_deltas.h"

static uint16_t rol16_x28(uint16_t x, unsigned int n) {
    return (uint16_t)(((uint32_t)x << n) | ((uint32_t)x >> (16u - n)));
}

static uint16_t f_x28(uint16_t x) {
    return (uint16_t)((x & rol16_x28(x, 5)) ^ rol16_x28(x, 1));
}

X28Recovery dfa_recover_x28(
    const uint16_t true_ct[2],
    uint16_t faults[16][2],
    uint16_t k31,
    uint16_t k30,
    uint16_t x29
) {
    X28Recovery result = {0};
    result.s31_normal = -1;
    result.s30_normal = -1;
    if (true_ct == 0 || faults == 0) return result;

    /* For each fault sample, enumerate its two unknown SFLL masks
       for rounds 31 and 30. */
    uint16_t possible_x29_fault[16][4];
    for (int pos = 0; pos < 16; ++pos) {
        const uint16_t fc_l = faults[pos][0];
        const uint16_t fc_r = faults[pos][1];
        for (int sf31 = 0; sf31 <= 1; ++sf31) {
            uint16_t xf30 = (uint16_t)(fc_l ^ f_x28(fc_r) ^ k31 ^ sf31);
            for (int sf30 = 0; sf30 <= 1; ++sf30) {
                possible_x29_fault[pos][sf31 * 2 + sf30] =
                    (uint16_t)(fc_r ^ f_x28(xf30) ^ k30 ^ sf30);
            }
        }
    }

    /* Enumerate the two normal SFLL masks at rounds 31 and 30. */
    for (int sn31 = 0; sn31 <= 1; ++sn31) {
        uint16_t xn30 = (uint16_t)(true_ct[0] ^ f_x28(true_ct[1]) ^ k31 ^ sn31);
        for (int sn30 = 0; sn30 <= 1; ++sn30) {
            uint16_t xn29 = (uint16_t)(true_ct[1] ^ f_x28(xn30) ^ k30 ^ sn30);

            /* Use X29 already recovered from the previous attack stage. */
            if (xn29 != x29) continue;

            /* Enumerate all possible 16-bit values of X28. */
            for (unsigned int candidate = 0; candidate < 65536u; ++candidate) {
                uint16_t x = (uint16_t)candidate;
                uint16_t fx = f_x28(x);
                bool all_samples_match = true;

                for (int pos = 0; pos < 16; ++pos) {
                    uint16_t flipped_x = (uint16_t)(x ^ (uint16_t)(1u << pos));
                    uint16_t expected = (uint16_t)((fx ^ f_x28(flipped_x)) & 0xFFFEu);
                    bool sample_match = false;
                    for (int fault_mask_choice = 0; fault_mask_choice < 4; ++fault_mask_choice) {
                        uint16_t delta = (uint16_t)((xn29 ^
                                            possible_x29_fault[pos][fault_mask_choice]) & 0xFFFEu);
                        if (delta == expected) {
                            sample_match = true;
                            break;
                        }
                    }
                    if (!sample_match) {
                        all_samples_match = false;
                        break;
                    }
                }

                if (all_samples_match) {
                    if (result.candidates == 0) {
                        result.x28 = x;
                        result.s31_normal = sn31;
                        result.s30_normal = sn30;
                    }
                    ++result.candidates;
                }
            }
        }
    }

    result.success = result.candidates > 0;
    result.unique = result.candidates == 1;
    return result;
}
