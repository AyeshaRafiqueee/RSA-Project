// break_key.cpp  -  break the toy key published by the instructor (B10)
// Uses only functions from rsa.cpp.
#include <iostream>
#include <string>
#include "rsa.h"

int main() {
    uint64 n = 1000036000099ULL;
    uint64 e = 65537;
    std::string ciphertext = "0614157364221 0502078796304 0031583460315";

    // 1. factor n by trial division: the first divisor found is p
    uint64 p = 2;
    while (n % p != 0) p++;
    uint64 q = n / p;

    // 2. phi and the private key
    uint64 phi = (p - 1) * (q - 1);
    uint64 d = mod_inverse(e, phi);

    // 3. decrypt
    std::string message = decrypt_text(ciphertext, n, d);

    std::cout << "p = " << p << "\n";
    std::cout << "q = " << q << "\n";
    std::cout << "phi = " << phi << "\n";
    std::cout << "private key d = " << d << "\n";
    std::cout << "decrypted message: " << message << std::endl;
    return 0;
}
