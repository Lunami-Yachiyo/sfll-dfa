#ifndef RECOVER_X29_FROM_DELTAS_H
#define RECOVER_X29_FROM_DELTAS_H

#include <stdint.h>

typedef struct {
    uint16_t value;       /* confirmed X29 bit values */
    uint16_t known_mask;  /* 1 = known, 0 = unresolved */
} X29Recovery;

/* Accumulate X29 evidence from one observed 4-delta sample.
   Returns 1 if an unambiguous fault position is consistent;
   returns 0 if ambiguous, unsupported, or contradictory. */
int recover_x29_from_deltas(uint16_t d2, uint16_t d3,
                            uint16_t d4, uint16_t d5,
                            X29Recovery *state, int *fault_pos);

int x29_complete(const X29Recovery *state);

#endif
