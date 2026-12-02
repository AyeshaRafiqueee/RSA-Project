// demo.cpp  -  interactive RSA demo (B9)
#include <cctype>
#include <iostream>
#include <string>
#include "rsa.h"

int main() {
    uint64 p, q, e, n = 0, d = 0;

    // 1. ask for p, q, e until generate_keys accepts them
    while (true) {
        std::cout << "Enter p q e: ";
        if (!(std::cin >> p >> q >> e)) {
            std::cout << "\nInput ended or was not a number." << std::endl;
            return 1;
        }
        try {
            generate_keys(p, q, e, n, d);
            break;
        } catch (const std::invalid_argument &ex) {
            std::cout << "Error: " << ex.what() << std::endl;
        }
    }

    // 2. print keys and block size
    int k = block_size(n);
    std::cout << "Public key: n = " << n << ", e = " << e << "\n";
    std::cout << "Private key: d = " << d << "\n";
    std::cout << "Block size: " << k << " letters\n";

    // 3. read the message on one line
    std::string message;
    std::cin.ignore(10000, '\n');                   // finish the line with p q e
    std::cout << "Message: ";
    std::getline(std::cin, message);

    // 4. cleaned message and plaintext numbers M
    std::string clean;
    for (size_t i = 0; i < message.size(); i++) {
        unsigned char c = (unsigned char)message[i];
        if (std::isalpha(c)) clean += (char)std::toupper(c);
    }
    std::cout << "Cleaned: " << clean << "\n";

    std::string padded = clean;
    while (padded.size() % (size_t)k != 0) padded += 'X';
    std::cout << "Plaintext blocks:";
    for (size_t pos = 0; pos < padded.size(); pos += (size_t)k) {
        uint64 M = 0;
        for (int j = 0; j < k; j++) M = M * 100 + (uint64)(padded[pos + j] - 'A');
        std::cout << " " << M;
    }
    std::cout << "\n";

    std::string cipher = encrypt_text(message, n, e);
    std::cout << "Ciphertext: " << cipher << "\n";

    // 5. decrypt and show
    std::cout << "Decrypted: " << decrypt_text(cipher, n, d) << std::endl;
    return 0;
}
