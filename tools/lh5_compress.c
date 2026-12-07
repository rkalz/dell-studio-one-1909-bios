#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#define DICBIT    13
#define DICSIZ    (1U << DICBIT)
#define THRESHOLD 3
#define MAXMATCH  256
#define NC        (256 + MAXMATCH + 2 - THRESHOLD) /* 510 */
#define NP        (DICBIT + 1)                     /* 14 */
#define NT        19
#define CBIT      9
#define PBIT      4
#define TBIT      5
#define BLOCKSIZE 16384

#define HASH_BITS 15
#define HASH_SIZE (1U << HASH_BITS)
#define HASH_MASK (HASH_SIZE - 1)
#define MAX_CHAIN 8192

typedef struct {
    FILE *out;
    uint32_t bitbuf;
    int bitcount;
    size_t bytes_written;
} BitWriter;

static void bw_init(BitWriter *bw, FILE *out) {
    bw->out = out;
    bw->bitbuf = 0;
    bw->bitcount = 0;
    bw->bytes_written = 0;
}

static void putbits(BitWriter *bw, int n, uint32_t x) {
    if (n == 0) return;
    x &= ((1U << n) - 1U);
    bw->bitbuf = (bw->bitbuf << n) | x;
    bw->bitcount += n;
    while (bw->bitcount >= 8) {
        bw->bitcount -= 8;
        uint8_t b = (uint8_t)((bw->bitbuf >> bw->bitcount) & 0xFF);
        fputc(b, bw->out);
        bw->bytes_written++;
    }
}

static void bw_flush(BitWriter *bw) {
    if (bw->bitcount > 0) {
        uint8_t b = (uint8_t)((bw->bitbuf << (8 - bw->bitcount)) & 0xFF);
        fputc(b, bw->out);
        bw->bytes_written++;
        bw->bitbuf = 0;
        bw->bitcount = 0;
    }
}

/* Okumura canonical Huffman builder with 16-bit max code length limit */
static int huf_n;
static uint32_t huf_freq[2 * NC];
static int huf_left[2 * NC], huf_right[2 * NC];
static int huf_heap[NC + 1];
static int huf_heapsize;
static int len_cnt[17];

static void downheap(int i) {
    int k = huf_heap[i];
    int j;
    while ((j = 2 * i) <= huf_heapsize) {
        if (j < huf_heapsize && huf_freq[huf_heap[j]] > huf_freq[huf_heap[j + 1]])
            j++;
        if (huf_freq[k] <= huf_freq[huf_heap[j]]) break;
        huf_heap[i] = huf_heap[j];
        i = j;
    }
    huf_heap[i] = k;
}

static void count_len(int i, int depth) {
    if (i < huf_n) {
        len_cnt[(depth < 16) ? depth : 16]++;
    } else {
        count_len(huf_left[i], depth + 1);
        count_len(huf_right[i], depth + 1);
    }
}

static void make_code(int n, const uint8_t *len, uint16_t *code) {
    uint16_t start[18];
    uint16_t count[17];
    memset(count, 0, sizeof(count));
    for (int i = 0; i < n; i++) {
        if (len[i] <= 16) count[len[i]]++;
    }
    start[1] = 0;
    for (int i = 1; i <= 16; i++) {
        start[i + 1] = (uint16_t)(start[i] + (count[i] << (16 - i)));
    }
    for (int i = 0; i < n; i++) {
        int l = len[i];
        if (l > 0) {
            code[i] = (uint16_t)(start[l] >> (16 - l));
            start[l] += (uint16_t)(1U << (16 - l));
        } else {
            code[i] = 0;
        }
    }
}

/* Returns -1 if 0/1 symbols (single_sym set), else >= 0 (normal tree built) */
static int make_tree(int nparm, const uint32_t *freqparm, uint8_t *lenparm, uint16_t *codeparm) {
    huf_n = nparm;
    huf_heapsize = 0;
    int avail = huf_n;
    int single = -1;

    memset(lenparm, 0, nparm);
    memset(codeparm, 0, nparm * sizeof(uint16_t));

    for (int i = 0; i < huf_n; i++) {
        huf_freq[i] = freqparm[i];
        if (freqparm[i] != 0) {
            huf_heap[++huf_heapsize] = i;
            single = i;
        }
    }
    if (huf_heapsize < 2) {
        return (huf_heapsize == 0) ? 0 : single;
    }

    for (int i = huf_heapsize / 2; i >= 1; i--) downheap(i);

    while (huf_heapsize > 1) {
        int i = huf_heap[1];
        huf_heap[1] = huf_heap[huf_heapsize--];
        downheap(1);
        int j = huf_heap[1];
        int k = avail++;
        huf_freq[k] = huf_freq[i] + huf_freq[j];
        huf_left[k] = i;
        huf_right[k] = j;
        huf_heap[1] = k;
        downheap(1);
    }
    int root = huf_heap[1];

    memset(len_cnt, 0, sizeof(len_cnt));
    count_len(root, 0);

    uint32_t cum = 0;
    for (int i = 16; i > 0; i--) {
        cum += ((uint32_t)len_cnt[i]) << (16 - i);
    }
    while (cum > (1U << 16)) {
        len_cnt[16]--;
        for (int i = 15; i > 0; i--) {
            if (len_cnt[i] != 0) {
                len_cnt[i]--;
                len_cnt[i + 1] += 2;
                break;
            }
        }
        cum--;
    }

    /* Sort active symbols by frequency descending, assign shortest lengths first */
    int syms[NC];
    int nsym = 0;
    for (int i = 0; i < huf_n; i++) {
        if (freqparm[i] != 0) syms[nsym++] = i;
    }
    for (int i = 0; i < nsym - 1; i++) {
        for (int j = i + 1; j < nsym; j++) {
            if (freqparm[syms[j]] > freqparm[syms[i]]) {
                int tmp = syms[i];
                syms[i] = syms[j];
                syms[j] = tmp;
            }
        }
    }
    int idx = 0;
    for (int l = 1; l <= 16; l++) {
        for (int k = 0; k < len_cnt[l]; k++) {
            lenparm[syms[idx++]] = (uint8_t)l;
        }
    }
    make_code(nparm, lenparm, codeparm);
    return -1;
}

static void write_pt_len(BitWriter *bw, int n, int nbit, int i_special, const uint8_t *pt_len, int single_sym) {
    if (single_sym >= 0) {
        putbits(bw, nbit, 0);
        putbits(bw, nbit, (uint32_t)single_sym);
        return;
    }
    while (n > 0 && pt_len[n - 1] == 0) n--;
    putbits(bw, nbit, (uint32_t)n);
    int i = 0;
    while (i < n) {
        int k = pt_len[i++];
        if (k <= 6) {
            putbits(bw, 3, (uint32_t)k);
        } else {
            putbits(bw, 3, 7);
            int extra = k - 7;
            while (extra-- > 0) putbits(bw, 1, 1);
            putbits(bw, 1, 0);
        }
        if (i == i_special) {
            int zeros = 0;
            while (zeros < 3 && i + zeros < n && pt_len[i + zeros] == 0) zeros++;
            putbits(bw, 2, (uint32_t)zeros);
            i += zeros;
        }
    }
}

static void write_c_len(BitWriter *bw, const uint8_t *c_len, int c_single) {
    if (c_single >= 0) {
        /* 0-length PT table isn't needed when c_len has 1 symbol */
        uint32_t dummy_freq[NT] = {0};
        uint8_t t_len[NT];
        uint16_t t_code[NT];
        int t_single = make_tree(NT, dummy_freq, t_len, t_code);
        write_pt_len(bw, NT, TBIT, 3, t_len, t_single);
        putbits(bw, CBIT, 0);
        putbits(bw, CBIT, (uint32_t)c_single);
        return;
    }
    int n = NC;
    while (n > 0 && c_len[n - 1] == 0) n--;

    uint32_t t_freq[NT] = {0};
    int i = 0;
    while (i < n) {
        int k = c_len[i++];
        if (k == 0) {
            int count = 1;
            while (i < n && c_len[i] == 0) { i++; count++; }
            if (count <= 2) {
                t_freq[0] += (uint32_t)count;
            } else if (count <= 18) {
                t_freq[1]++;
            } else if (count == 19) {
                t_freq[0]++;
                t_freq[1]++;
            } else {
                t_freq[2]++;
            }
        } else {
            t_freq[k + 2]++;
        }
    }

    uint8_t t_len[NT];
    uint16_t t_code[NT];
    int t_single = make_tree(NT, t_freq, t_len, t_code);
    write_pt_len(bw, NT, TBIT, 3, t_len, t_single);

    putbits(bw, CBIT, (uint32_t)n);
    i = 0;
    while (i < n) {
        int k = c_len[i++];
        if (k == 0) {
            int count = 1;
            while (i < n && c_len[i] == 0) { i++; count++; }
            if (count <= 2) {
                for (int j = 0; j < count; j++) {
                    if (t_single < 0) putbits(bw, t_len[0], t_code[0]);
                }
            } else if (count <= 18) {
                if (t_single < 0) putbits(bw, t_len[1], t_code[1]);
                putbits(bw, 4, (uint32_t)(count - 3));
            } else if (count == 19) {
                if (t_single < 0) putbits(bw, t_len[0], t_code[0]);
                if (t_single < 0) putbits(bw, t_len[1], t_code[1]);
                putbits(bw, 4, 15);
            } else {
                if (t_single < 0) putbits(bw, t_len[2], t_code[2]);
                putbits(bw, CBIT, (uint32_t)(count - 20));
            }
        } else {
            if (t_single < 0) putbits(bw, t_len[k + 2], t_code[k + 2]);
        }
    }
}

typedef struct {
    uint16_t c;
    uint16_t dist; /* 1..8192 when c >= 256 */
} Token;

static void flush_block(BitWriter *bw, const Token *toks, int count,
                        const uint32_t *c_freq, const uint32_t *p_freq) {
    if (count == 0) return;

    uint8_t c_len[NC], p_len[NP];
    uint16_t c_code[NC], p_code[NP];
    int c_single = make_tree(NC, c_freq, c_len, c_code);
    int p_single = make_tree(NP, p_freq, p_len, p_code);

    putbits(bw, 16, (uint32_t)count);
    write_c_len(bw, c_len, c_single);
    write_pt_len(bw, NP, PBIT, -1, p_len, p_single);

    for (int i = 0; i < count; i++) {
        uint16_t c = toks[i].c;
        if (c_single < 0) putbits(bw, c_len[c], c_code[c]);
        if (c >= 256) {
            uint32_t p_val = (uint32_t)(toks[i].dist - 1);
            int p_sym = 0;
            if (p_val == 1) {
                p_sym = 1;
            } else if (p_val >= 2) {
                uint32_t tmp = p_val;
                while (tmp >>= 1) p_sym++;
                p_sym++;
            }
            if (p_single < 0) putbits(bw, p_len[p_sym], p_code[p_sym]);
            if (p_sym > 1) {
                putbits(bw, p_sym - 1, p_val);
            }
        }
    }
}

static inline uint32_t hash3(const uint8_t *p) {
    return (((uint32_t)p[0] << 10) ^ ((uint32_t)p[1] << 5) ^ (uint32_t)p[2]) & HASH_MASK;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <input> <output>\n", argv[0]);
        return 1;
    }
    FILE *fin = fopen(argv[1], "rb");
    if (!fin) { perror("fopen in"); return 1; }
    fseek(fin, 0, SEEK_END);
    long fsz = ftell(fin);
    fseek(fin, 0, SEEK_SET);
    size_t n = (size_t)fsz;
    uint8_t *buf = (uint8_t *)malloc(n + MAXMATCH + 4);
    if (!buf) return 1;
    if (fread(buf, 1, n, fin) != n) return 1;
    fclose(fin);

    FILE *fout = fopen(argv[2], "wb");
    if (!fout) { perror("fopen out"); return 1; }

    int32_t *head = (int32_t *)malloc(HASH_SIZE * sizeof(int32_t));
    int32_t *prev = (int32_t *)malloc(DICSIZ * sizeof(int32_t));
    Token *toks = (Token *)malloc(BLOCKSIZE * sizeof(Token));
    if (!head || !prev || !toks) return 1;
    for (uint32_t i = 0; i < HASH_SIZE; i++) head[i] = -1;
    for (uint32_t i = 0; i < DICSIZ; i++) prev[i] = -1;

    BitWriter bw;
    bw_init(&bw, fout);

    uint32_t c_freq[NC] = {0};
    uint32_t p_freq[NP] = {0};
    int tok_cnt = 0;

    size_t pos = 0;
    while (pos < n) {
        size_t best_len = 0, best_dist = 0;
        if (pos + THRESHOLD <= n) {
            uint32_t h = hash3(&buf[pos]);
            int32_t cur = head[h];
            size_t maxl = (n - pos < MAXMATCH) ? (n - pos) : MAXMATCH;
            int chain = 0;
            while (cur >= 0 && (size_t)cur < pos && (pos - (size_t)cur) <= DICSIZ && chain < MAX_CHAIN) {
                size_t len = 0;
                while (len < maxl && buf[cur + len] == buf[pos + len]) len++;
                if (len >= THRESHOLD && len > best_len) {
                    best_len = len;
                    best_dist = pos - (size_t)cur;
                    if (best_len == maxl) break;
                }
                cur = prev[cur & (DICSIZ - 1)];
                chain++;
            }
            /* Insert current pos */
            prev[pos & (DICSIZ - 1)] = head[h];
            head[h] = (int32_t)pos;

            /* Lazy match check at pos + 1 */
            if (best_len >= THRESHOLD && best_len < MAXMATCH && pos + 1 + THRESHOLD <= n) {
                uint32_t h2 = hash3(&buf[pos + 1]);
                int32_t cur2 = head[h2];
                size_t maxl2 = (n - (pos + 1) < MAXMATCH) ? (n - (pos + 1)) : MAXMATCH;
                size_t best_len2 = 0;
                int chain2 = 0;
                while (cur2 >= 0 && (size_t)cur2 < pos + 1 && ((pos + 1) - (size_t)cur2) <= DICSIZ && chain2 < MAX_CHAIN) {
                    size_t len2 = 0;
                    while (len2 < maxl2 && buf[cur2 + len2] == buf[pos + 1 + len2]) len2++;
                    if (len2 >= THRESHOLD && len2 > best_len2) {
                        best_len2 = len2;
                        if (best_len2 == maxl2) break;
                    }
                    cur2 = prev[cur2 & (DICSIZ - 1)];
                    chain2++;
                }
                if (best_len2 > best_len) {
                    best_len = 0; /* Emit literal at pos, take better match at pos + 1 */
                }
            }
        }

        if (best_len >= THRESHOLD) {
            uint16_t c = (uint16_t)(best_len + 256 - THRESHOLD);
            toks[tok_cnt].c = c;
            toks[tok_cnt].dist = (uint16_t)best_dist;
            tok_cnt++;
            c_freq[c]++;

            uint32_t p_val = (uint32_t)(best_dist - 1);
            int p_sym = 0;
            if (p_val == 1) p_sym = 1;
            else if (p_val >= 2) {
                uint32_t tmp = p_val;
                while (tmp >>= 1) p_sym++;
                p_sym++;
            }
            p_freq[p_sym]++;

            for (size_t k = 1; k < best_len; k++) {
                if (pos + k + THRESHOLD <= n) {
                    uint32_t hk = hash3(&buf[pos + k]);
                    prev[(pos + k) & (DICSIZ - 1)] = head[hk];
                    head[hk] = (int32_t)(pos + k);
                }
            }
            pos += best_len;
        } else {
            uint16_t c = buf[pos];
            toks[tok_cnt].c = c;
            toks[tok_cnt].dist = 0;
            tok_cnt++;
            c_freq[c]++;
            pos++;
        }

        if (tok_cnt == BLOCKSIZE) {
            flush_block(&bw, toks, tok_cnt, c_freq, p_freq);
            memset(c_freq, 0, sizeof(c_freq));
            memset(p_freq, 0, sizeof(p_freq));
            tok_cnt = 0;
        }
    }

    if (tok_cnt > 0) {
        flush_block(&bw, toks, tok_cnt, c_freq, p_freq);
    }
    bw_flush(&bw);
    fclose(fout);
    free(head);
    free(prev);
    free(toks);
    free(buf);
    return 0;
}
