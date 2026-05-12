#include <stdio.h>
#include <stdlib.h>
#include <string.h>

unsigned char key[] = {
    0x5A, 0x8F, 0x3C, 0x71, 0xE2, 0x9D, 0x44, 0xB6,
    0x1F, 0xC8, 0x7A, 0x33, 0xEE, 0x55, 0x98, 0x2B,
    0x6D, 0x14, 0xAF, 0x80, 0x39, 0xCB, 0x67, 0xF2,
    0x0A, 0xBD, 0x51, 0xE7, 0x22, 0x94, 0x4E, 0xD1
};
#define KEYLEN sizeof(key)

int main(int argc, char* argv[]) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <input> <output>\n", argv[0]);
        return 1;
    }
    FILE* in = fopen(argv[1], "rb");
    if (!in) {
        fprintf(stderr, "Cannot open input file: %s\n", argv[1]);
        return 1;
    }
    FILE* out = fopen(argv[2], "wb");
    if (!out) {
        fclose(in);
        fprintf(stderr, "Cannot create output file: %s\n", argv[2]);
        return 1;
    }

    int c;
    size_t i = 0;
    while ((c = fgetc(in)) != EOF) {
        fputc(c ^ key[i % KEYLEN], out);
        i++;
    }
    fclose(in);
    fclose(out);
    return 0;
}