#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <time.h>

#include "encryption.h"
#include "dfa.h"
#include "decryption.h"
#include "recover_x28_from_deltas.h"

int main(){
    FILE *fp = fopen("result.csv", "w");
    fprintf(fp, "trial,k28,k29,k30,k31,sfll,\n");

    for (int trial=0; trial<1; trial++)
    {

    //STEP 1 INITIALIZATION
    srand((unsigned int)time(NULL) + trial);    
    const uint16_t text32[] = {0x6565, 0x6877};
    const uint16_t key64[] = {0x0100, 0x0908, 0x1110, 0x1918};
    uint16_t true_ciphertext[2] = {0, 0};
    
    uint16_t sfll = 0;
    while (sfll == 0) sfll = rand();
    //sfll = 0x5bec;
    //sfll = 0x3685;
    //sfll = 0x41A8;
    printf("sfll = %x\n", sfll);
    //uint16_t input_sfll_key = sfll;
    uint16_t input_sfll_key = 0;

    int roundtext_record[6][16] = {0};
    int roundkey_record[4][16];
    for (int idx=0; idx<4; idx++){
        for (int idx2=0; idx2<16; idx2++){
            roundkey_record[idx][idx2] = -1;
        }
    }
    uint16_t round_key[4] = {0};
    int sfll_key[16]; for (int idx=0; idx<16; idx++) sfll_key[idx] = -1;
    //STEP 1 OVER

    //STEP 2 GET TRUE AND FAULT CIPHERTEXT
    {
    uint16_t plaintext[] = {text32[0], text32[1]};
    uint16_t keys[] = {key64[0], key64[1], key64[2], key64[3]};
    true_sfll_encryption(keys, plaintext, sfll, &input_sfll_key);
    true_ciphertext[0] = plaintext[0];
    true_ciphertext[1] = plaintext[1];
    printf("TRUE CIPHERTEXT = %x %x\n", true_ciphertext[0], true_ciphertext[1]);
    }
    //STEP 2 OVER

    //STEP 3
    //GET K31
    for (int idx=0; idx<16; idx++)
    {
    uint16_t plaintext[] = {text32[0], text32[1]};
    uint16_t keys[] = {key64[0], key64[1], key64[2], key64[3]};
    int injection_pos = rand() % 16;
    injection_pos = idx;
    fault_sfll_encryption(keys, plaintext, 30, idx, sfll, &input_sfll_key);
    uint16_t fault_ciphertext[2] = {plaintext[0], plaintext[1]};
    //printf("FAULT CIPHERTEXT = %x %x\n", fault_ciphertext[0],fault_ciphertext[1]);
    round_key[3] = dfa_k31_with_sfll(
        true_ciphertext,
        fault_ciphertext,
        roundtext_record[3],
        round_key[3],
        roundkey_record[3],
        sfll_key,
        &input_sfll_key
    );    
    }  
    printf("K31 = %4x\n", round_key[3]);
    //STEP 3 OVER

    return 0;

    //STEP 4
    //GET X29

    uint16_t x29 = 0;

    // Initialize X29 record
    for (int i = 0; i < 16; i++) {
        roundtext_record[2][i] = -1;
    }

    // Recover X29
    for (int idx = 0; idx < 16; idx++)
    {
        uint16_t plaintext[] = {text32[0], text32[1]};
        uint16_t keys[] = {key64[0], key64[1], key64[2], key64[3]};

        // Fault injection at round 29, bit idx
        fault_sfll_encryption(
            keys,
            plaintext,
            29,
            idx,
            sfll,
            &input_sfll_key
        );

        uint16_t fault_ciphertext[2] = {
            plaintext[0],
            plaintext[1]
        };

        // Recover X29
        x29 = dfa_x29_with_sfll(
            true_ciphertext,
            fault_ciphertext,
            roundtext_record[2],
            round_key[3],
            round_key[2],
            sfll_key,
            &input_sfll_key
        );
    }


    // Check whether X29 has been completely recovered
    int complete = 1;

    for (int i = 0; i < 16; i++) {
        if (roundtext_record[2][i] == -1) {
            complete = 0;
            break;
        }
    }

    if (complete) {

        // Reconstruct X29 from recovered bits
        x29 = 0;

        for (int i = 0; i < 16; i++) {
            if (roundtext_record[2][i] == 1) {
                x29 |= (uint16_t)(1u << i);
            }
        }

        printf("X29 = %04X\n", x29);

    } else {
        printf("X29 RECOVERY FAILED\n");
    }

    //GET K30
    for (int idx=0; idx<16; idx++)
    {
    uint16_t plaintext[] = {text32[0], text32[1]};
    uint16_t keys[] = {key64[0], key64[1], key64[2], key64[3]};
    int injection_pos = rand() % 16;
    fault_sfll_encryption(keys, plaintext, 29, idx, sfll, &input_sfll_key);
    uint16_t fault_ciphertext[2] = {plaintext[0], plaintext[1]};
    //printf("FAULT CIPHERTEXT = %x %x\n", fault_ciphertext[0],fault_ciphertext[1]);
    round_key[2] = dfa_k30_with_sfll(
        true_ciphertext,
        fault_ciphertext,
        roundtext_record[2],
        round_key[3],
        round_key[2],
        sfll_key,
        &input_sfll_key,
        x29
    );      
    } 
    printf("K30 = %4x\n", round_key[2]);
    //STEP 4 OVER

    // STEP 5
    // GET X28

    uint16_t x28 = 0;

    // Store 16 fault ciphertexts
    uint16_t fault_ct28[16][2] = {{0}};

    // Generate fault ciphertexts
    for (int idx = 0; idx < 16; idx++)
    {
        uint16_t plaintext[] = {
            text32[0],
            text32[1]
        };

        uint16_t keys[] = {
            key64[0],
            key64[1],
            key64[2],
            key64[3]
        };

        // Fault injection at round 28
        fault_sfll_encryption(
            keys,
            plaintext,
            28,
            idx,
            sfll,
            &input_sfll_key
        );

        fault_ct28[idx][0] = plaintext[0];
        fault_ct28[idx][1] = plaintext[1];
    }

    // Recover X28
    X28Recovery result = dfa_recover_x28(
        true_ciphertext,
        fault_ct28,
        round_key[3],   // K31
        round_key[2],   // K30
        x29
    );

    // Check recovery result
    if (!result.success || !result.unique)
    {
        printf(
            "X28 RECOVERY FAILED: candidates = %u\n",
            (unsigned)result.candidates
        );

        fclose(fp);
        return 1;
    }

    // Save recovered X28
    x28 = result.x28;

    printf("X28 = %04X\n", x28);
    printf("S31_NORMAL = %d\n", result.s31_normal);
    printf("S30_NORMAL = %d\n", result.s30_normal);

    //GET K29
    for (int idx=0; idx<16; idx++)
    {
    uint16_t plaintext[] = {text32[0], text32[1]};
    uint16_t keys[] = {key64[0], key64[1], key64[2], key64[3]};
    fault_sfll_encryption(keys, plaintext, 28, idx, sfll, &input_sfll_key);
    uint16_t fault_ciphertext[2] = {plaintext[0], plaintext[1]};
    //printf("FAULT CIPHERTEXT = %x %x\n", fault_ciphertext[0],fault_ciphertext[1]);
    round_key[1] = dfa_k29_with_sfll(
        true_ciphertext,
        fault_ciphertext,
        roundtext_record[1],
        round_key[3],
        round_key[2],
        round_key[1],
        sfll_key,
        &input_sfll_key
    );    
    } 
    printf("K29 = %4x\n", round_key[1]);
    //STEP 5 OVER

    return 0;

    //STEP 6 GET K28
    for (int idx=0; idx<16; idx++)
    {
    uint16_t plaintext[] = {text32[0], text32[1]};
    uint16_t keys[] = {key64[0], key64[1], key64[2], key64[3]};
    fault_sfll_encryption(keys, plaintext, 27, idx, sfll, &input_sfll_key);
    uint16_t fault_ciphertext[2] = {plaintext[0], plaintext[1]};
    //printf("FAULT CIPHERTEXT = %x %x\n", fault_ciphertext[0],fault_ciphertext[1]);
    round_key[0] = dfa_k28_with_sfll(
        true_ciphertext,
        fault_ciphertext,
        roundtext_record[0],
        round_key[3],
        round_key[2],
        round_key[1],
        round_key[0],
        sfll_key,
        &input_sfll_key
    );    
    }
    printf("K28 = %4x\n", round_key[0]);
    //STEP 6 OVER f37b



    //STEP 7 CHECK KEYS
    //FILE OUTPUT
    fprintf(fp, "%d,", trial+1);

    for (int idx=0; idx<4; idx++){
        //printf("K%d = %04x  ", idx+28, round_key[idx]);
        fprintf(fp, "%04x,", round_key[idx]);    
    }

    fprintf(fp, "%04x,", sfll);
    fprintf(fp, "\n");
    
    for (int idx=0; idx<4; idx++){
        //printf("K%d = %04x  ", idx+28, round_key[idx] ^ sfll);
    }
    printf("\n");
    //printf("6155 a2e8 92b1 7fbe\n");
    //FILE OUTPUT OVER

    //STEP 7 OVER



    //STEP 8 RECOVER MASTER KEY
    //recover_master_key(round_key[0], round_key[1], round_key[2], round_key[3]);
    //recover_master_key(round_key[0] ^ ll, round_key[1] ^ ll, round_key[2] ^ ll, round_key[3]);
    //STEP 8 OVER

    }

    fclose(fp);

    return 0;
}
