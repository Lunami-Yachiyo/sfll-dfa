#ifndef RECOVER_X28_FROM_DELTAS_H
#define RECOVER_X28_FROM_DELTAS_H

#include <stdint.h>
#include <stdbool.h>

typedef struct {
    bool success;          /* at least one model-consistent candidate */
    bool unique;           /* exactly one (X28, S31_NORMAL, S30_NORMAL) hypothesis */
    uint16_t x28;          /* valid only when success && unique */
    uint32_t candidates;   /* number of surviving state/mask hypotheses */
    int s31_normal;        /* valid only when success && unique */
    int s30_normal;        /* valid only when success && unique */
} X28Recovery;

/*
 * Recover the normal round-28 left input X28 from 16 fault ciphertexts.
 * Assumptions:
 *   - faults[i] was produced by flipping bit i of the left input of round 28;
 *   - SFLL may flip only bit 0 of a round output (net strip XOR restore);
 *   - k31, k30 are usable known round-key candidates;
 *   - x29 was recovered from other fault data;
 *   - all ciphertexts use the same plaintext and protection configuration.
 * This routine DOES NOT use the secret pattern, master key, or restore key.
 * An unresolved ambiguity is reported, not silently resolved.
 */
X28Recovery dfa_recover_x28(
    const uint16_t true_ct[2],
    uint16_t faults[16][2],
    uint16_t k31,
    uint16_t k30,
    uint16_t x29
);

#endif
