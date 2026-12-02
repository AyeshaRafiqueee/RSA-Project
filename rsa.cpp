// rsa.cpp  -  RSA from scratch (B0 - B8)
// Only +, -, *, / and % are used on integers. No __int128, pow, GMP, Boost or OpenSSL.
#include "rsa.h"

#include <cctype>
#include <vector>

// ---------------------------------------------------------------------------
// B0 : mul_mod
// (a * b) mod m by repeated doubling, so no product ever exceeds 2m < 2^64.
// Same idea as fast exponentiation, with addition in place of multiplication.
// ---------------------------------------------------------------------------
uint64 mul_mod(uint64 a, uint64 b, uint64 m) {
    if (m == 0) throw std::invalid_argument("modulus is zero");
    a = a % m;
    b = b % m;
    uint64 result = 0;
    while (b > 0) {
        if (b % 2 == 1) result = (result + a) % m;   // last bit of b is 1
        a = (a + a) % m;                             // a doubles
        b = b / 2;                                   // drop the last bit of b
    }
    return result;
}

// ---------------------------------------------------------------------------
// B1 : mod_exp  (Rosen Algorithm 5, fast modular exponentiation)
// Returns b^n mod m. Every product goes through mul_mod.
// ---------------------------------------------------------------------------
uint64 mod_exp(uint64 b, uint64 n, uint64 m) {
    if (m == 0) throw std::invalid_argument("modulus is zero");
    uint64 x = 1 % m;          // so that m = 1 gives 0
    uint64 power = b % m;
    while (n > 0) {
        if (n % 2 == 1) x = mul_mod(x, power, m);    // bit a_i = 1
        power = mul_mod(power, power, m);            // square
        n = n / 2;
    }
    return x;
}

// ---------------------------------------------------------------------------
// B2 : gcd  (Euclidean algorithm, Rosen Algorithm 1)
// Works because gcd(a, b) = gcd(b, a mod b)  (the gcd Lemma).
// ---------------------------------------------------------------------------
uint64 gcd(uint64 a, uint64 b) {
    while (b != 0) {
        uint64 r = a % b;
        a = b;
        b = r;
    }
    return a;
}

// ---------------------------------------------------------------------------
// B3 : extended_gcd  (Bezout's Theorem: g = s*a + t*b)
// Step 1: divide forward, saving every quotient.
// Step 2: substitute backward, one update (x, y) -> (y, x - q*y) per quotient.
// ---------------------------------------------------------------------------
long long extended_gcd(long long a, long long b, long long &s, long long &t) {
    std::vector<long long> quotients;
    long long r0 = a, r1 = b;
    while (r1 != 0) {
        quotients.push_back(r0 / r1);
        long long r2 = r0 % r1;
        r0 = r1;
        r1 = r2;
    }
    long long g = r0;                       // last nonzero remainder

    long long x = 1, y = 0;                 // g = 1*g + 0*0
    for (int i = (int)quotients.size() - 1; i >= 0; i--) {
        long long q = quotients[i];
        long long next_y = x - q * y;
        x = y;
        y = next_y;
    }
    s = x;
    t = y;
    return g;
}

// ---------------------------------------------------------------------------
// B4 : mod_inverse  (Inverse Theorem: an inverse exists iff gcd(a, m) = 1)
// ---------------------------------------------------------------------------
uint64 mod_inverse(uint64 a, uint64 m) {
    long long s, t;
    long long g = extended_gcd((long long)a, (long long)m, s, t);
    if (g != 1) throw std::invalid_argument("no inverse");
    long long r = s % (long long)m;         // the cast matters: s may be negative
    if (r < 0) r += (long long)m;
    return (uint64)r;
}

// ---------------------------------------------------------------------------
// B5 : is_prime  (trial division up to sqrt(n))
// d <= n / d means the same as d*d <= n but can never overflow.
// ---------------------------------------------------------------------------
bool is_prime(uint64 n) {
    if (n < 2) return false;
    for (uint64 d = 2; d <= n / d; d++) {
        if (n % d == 0) return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// B6 : generate_keys
// n = p*q and d = inverse of e modulo (p-1)(q-1).
// ---------------------------------------------------------------------------
void generate_keys(uint64 p, uint64 q, uint64 e, uint64 &n, uint64 &d) {
    const uint64 LIMIT = 2147483648ULL;     // 2^31, so that p*q fits in 64 bits
    if (p >= LIMIT || q >= LIMIT) throw std::invalid_argument("p and q must be below 2^31");
    if (!is_prime(p)) throw std::invalid_argument("p is not prime");
    if (!is_prime(q)) throw std::invalid_argument("q is not prime");
    if (p == q) throw std::invalid_argument("p and q must be different");

    uint64 phi = (p - 1) * (q - 1);
    if (e <= 1 || e >= phi) throw std::invalid_argument("e must satisfy 1 < e < (p-1)(q-1)");
    if (gcd(e, phi) != 1) throw std::invalid_argument("e is not coprime to (p-1)(q-1)");

    n = p * q;
    d = mod_inverse(e, phi);
}

// ---------------------------------------------------------------------------
// B7 : encrypt / decrypt   C = M^e mod n,   M = C^d mod n
// ---------------------------------------------------------------------------
uint64 encrypt(uint64 M, uint64 n, uint64 e) {
    if (M >= n) throw std::invalid_argument("message block must be less than n");
    return mod_exp(M, e, n);
}

uint64 decrypt(uint64 C, uint64 n, uint64 d) {
    if (C >= n) throw std::invalid_argument("ciphertext block must be less than n");
    return mod_exp(C, d, n);
}

// ---------------------------------------------------------------------------
// B8 : text encryption with Rosen's encoding A = 00, B = 01, ..., Z = 25
// ---------------------------------------------------------------------------

// Largest k such that the k-letter block "ZZ..Z" = 2525...25 (2k digits) is < n.
int block_size(uint64 n) {
    uint64 z = 25;
    if (z >= n) throw std::invalid_argument("n is too small to hold even one letter");
    int k = 1;
    while (k < 9) {
        uint64 next = z * 100 + 25;
        if (next >= n) break;
        z = next;
        k++;
    }
    return k;
}

std::string encrypt_text(const std::string &text, uint64 n, uint64 e) {
    int k = block_size(n);

    // 1. keep only letters, upper case
    std::string clean;
    for (size_t i = 0; i < text.size(); i++) {
        unsigned char c = (unsigned char)text[i];
        if (std::isalpha(c)) clean += (char)std::toupper(c);
    }
    // 2. pad with 'X' to a multiple of k
    while (clean.size() % (size_t)k != 0) clean += 'X';

    size_t width = std::to_string(n).length();
    std::string out;
    for (size_t pos = 0; pos < clean.size(); pos += (size_t)k) {
        // 3. k letters -> one number M
        uint64 M = 0;
        for (int j = 0; j < k; j++) M = M * 100 + (uint64)(clean[pos + j] - 'A');
        // 4. encrypt
        uint64 C = encrypt(M, n, e);
        // 5. write with exactly as many digits as n, leading zeros
        std::string s = std::to_string(C);
        while (s.length() < width) s = "0" + s;
        // 6. single spaces between blocks
        if (!out.empty()) out += ' ';
        out += s;
    }
    return out;
}

std::string decrypt_text(const std::string &blocks, uint64 n, uint64 d) {
    int k = block_size(n);
    std::string result;

    uint64 num = 0;
    bool have_digits = false;
    // lambda: process one finished number
    auto process = [&](uint64 C) {
        uint64 M = decrypt(C, n, d);
        std::string group(k, 'A');
        for (int j = k - 1; j >= 0; j--) {          // from right to left
            uint64 v = M % 100;
            M = M / 100;
            if (v > 25) throw std::invalid_argument("bad block: wrong key?");
            group[j] = (char)('A' + v);
        }
        if (M != 0) throw std::invalid_argument("bad block: wrong key?");
        result += group;
    };

    for (size_t i = 0; i < blocks.size(); i++) {
        char c = blocks[i];
        if (c >= '0' && c <= '9') {
            if (num > n / 10) throw std::invalid_argument("ciphertext block must be less than n");
            num = num * 10 + (uint64)(c - '0');
            have_digits = true;
        } else {                                     // space: number complete
            if (have_digits) process(num);
            num = 0;
            have_digits = false;
        }
    }
    if (have_digits) process(num);                   // end of string
    return result;
}
