#ifndef DFA_DELTA_CORRECTION_H
#define DFA_DELTA_CORRECTION_H
#include <stdint.h>
#include <stdbool.h>
typedef struct {
    bool ok;
    int fault_pos;
    uint16_t delta2, delta3, delta4, delta5;
    uint16_t delta2_after_r31;   /* after undoing round-31 SFLL, before r30 bit0 */
    uint16_t x30_true, x30_fault;
    uint8_t s31_fault;
    uint8_t extra30;            /* delta2_after_r31 xor (1 << fault_pos) */
    uint8_t extra3;             /* delta3's extra bit 0 */
} DeltaCorrection;

DeltaCorrection correct_deltas(uint16_t d2, uint16_t d3,
                                uint16_t d4, uint16_t d5,
                                uint16_t CT_L, uint16_t CT_R,
                                uint16_t K31, uint16_t X29);
#endif
