#include "recover_x29_from_deltas.h"
#include <stdio.h>

/* SIMECK32/64, single-bit injection into the left input of round 29.
   SFLL net perturbation of a round output affects bit 0 only.
   This module accumulates partial information about X29; it never
   treats an unresolved bit as a recovered zero. */

static unsigned bit16(uint16_t x, unsigned bit) {
    return (unsigned)((x >> bit) & 1u);
}

/* Returns one inferred fault position, or -1 if absent/ambiguous. */
static int infer_fault_pos_from_d3(uint16_t d3) {
    int found = -1;
    for (int pos = 0; pos < 16; ++pos) {
        unsigned mandatory = (unsigned)(pos + 1) & 15u;
        unsigned other = (unsigned)(pos + 5) & 15u;
        uint16_t allowed = (uint16_t)((1u << pos) |
                                      (1u << mandatory) |
                                      (1u << other) | 1u);
        if ((d3 & (uint16_t)~allowed) != 0) continue;
        if (mandatory != 0 && bit16(d3, mandatory) == 0) continue;
        if (found != -1) return -1; /* ambiguous position */
        found = pos;
    }
    return found;
}

/* Only trust a delta bit if it is NOT bit 0. */
static int add_observation(X29Recovery *state, unsigned state_bit,
                           uint16_t d3, unsigned delta_bit) {
    if (delta_bit == 0) return 1;
    uint16_t mask = (uint16_t)(1u << state_bit);
    uint16_t val = (uint16_t)(bit16(d3, delta_bit) << state_bit);
    if ((state->known_mask & mask) != 0) {
        return (state->value & mask) == val;
    }
    state->known_mask |= mask;
    state->value = (uint16_t)((state->value & ~mask) | val);
    return 1;
}

/* Returns 1 if the sample contributes consistently; 0 if rejected.
   This interface accepts d2..d5, but in this attack model only d3
   directly constrains X29 before any SFLL round-state recovery.
   d2,d4,d5 should be retained for later K30/SFLL consistency checks. */
int recover_x29_from_deltas(uint16_t d2, uint16_t d3,
                            uint16_t d4, uint16_t d5,
                            X29Recovery *state, int *fault_pos) {
    (void)d2; (void)d4; (void)d5;
    if (!state) return 0;
    int pos = infer_fault_pos_from_d3(d3);
    if (pos < 0) return 0;

    X29Recovery candidate = *state; /* atomic: reject conflicts safely */
    unsigned i = (unsigned)pos;
    if (!add_observation(&candidate, (i + 11u) & 15u, d3, i))
        return 0;
    if (!add_observation(&candidate, (i + 5u) & 15u, d3, (i + 5u) & 15u))
        return 0;

    *state = candidate;
    if (fault_pos) *fault_pos = pos;
    return 1;
}

/* Return 1 if all 16 bits were recovered, 0 otherwise. */
int x29_complete(const X29Recovery *state) {
    return state && state->known_mask == UINT16_MAX;
}

#ifdef TEST_X29_RECOVERY
int main(void) {
    const uint16_t d3_samples[16] = {
        0x0022, 0x0047, 0x000d, 0x0119,
        0x0030, 0x0040, 0x08c0, 0x1181,
        0x2301, 0x4400, 0x8c01, 0x1801,
        0x2003, 0x6005, 0x8008, 0x0000
    };
    X29Recovery state = {0, 0};
    for (int j = 0; j < 16; ++j) {
        int pos = -1;
        /* d2,d4,d5 are 0 in this isolated test because this recovery
           stage intentionally uses only d3. In the actual caller,
           pass the real four observed deltas. */
        int ok = recover_x29_from_deltas(0, d3_samples[j], 0, 0,
                                         &state, &pos);
        printf("sample=%2d ok=%d pos=%2d known=%04X value=%04X complete=%d\n",
               j, ok, pos, state.known_mask, state.value,
               x29_complete(&state));
    }
    return x29_complete(&state) && state.value == 0xF96E ? 0 : 1;
}
#endif
