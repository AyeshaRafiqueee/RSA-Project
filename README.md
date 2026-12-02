# RSA Project: Part B (C++17)

Discrete Structures, Fall 2026. RSA built from scratch with only `+ - * / %` on integers
(no `__int128`, `pow`, GMP, Boost.Multiprecision or OpenSSL).

## Files

| File | Contents |
| --- | --- |
| `rsa.h` | Declarations (as given in the brief) |
| `rsa.cpp` | B0 to B8: `mul_mod`, `mod_exp`, `gcd`, `extended_gcd`, `mod_inverse`, `is_prime`, `generate_keys`, `encrypt`, `decrypt`, `block_size`, `encrypt_text`, `decrypt_text` |
| `test_rsa.cpp` | B9: every assert from the brief, then prints `All tests passed` |
| `demo.cpp` | B9: interactive demo |
| `break_key.cpp` | B10: breaks the published toy key |
| `computations.pdf` | Part A, handwritten and scanned (add your own scan here) |

## Compile and run

Tests:

    g++ -std=c++17 -O2 rsa.cpp test_rsa.cpp -o test_rsa
    ./test_rsa

Demo:

    g++ -std=c++17 -O2 rsa.cpp demo.cpp -o demo
    ./demo

Break the toy key:

    g++ -std=c++17 -O2 rsa.cpp break_key.cpp -o break_key
    ./break_key

## Output of `./test_rsa`

    All tests passed

## Sample run of `./demo`

    Enter p q e: 43 59 13
    Public key: n = 2537, e = 13
    Private key: d = 937
    Block size: 2 letters
    Message: Stop!
    Cleaned: STOP
    Plaintext blocks: 1819 1415
    Ciphertext: 2081 2182
    Decrypted: STOP

Invalid input is rejected and asked again (for example `42 59 13` prints `Error: p is not prime`).

## Output of `./break_key` (B10)

    p = 1000003
    q = 1000033
    phi = 1000034000064
    private key d = 983264276609
    decrypted message: NUMBERTHEORYISFUNX

(The message is NUMBER THEORY IS FUN. The final `X` is the padding letter that fills the last block of 6 letters (17 letters + 1 padding = 18).)

This attack works only because n is small: trial division needs about 10^6 steps here
(it finishes in a few milliseconds), but about 10^308 steps for a real 2048-bit key.

## Design notes

* `mul_mod` uses repeated doubling, so no intermediate value exceeds 2m, which fits in 64 bits since m < 2^63.
* `extended_gcd` saves the quotients going forward and substitutes backward with (x, y) -> (y, x - q*y).
* `mod_inverse` casts to `long long` before `%` so a negative Bezout coefficient is handled correctly.
* `generate_keys` throws `std::invalid_argument` if p or q is not prime, p == q, or e is not valid for (p-1)(q-1).
* `decrypt_text` throws `std::invalid_argument` if a decrypted block is not made of valid letters (wrong key).

## Sources

Rosen, Discrete Mathematics and Its Applications, sections 4.1 to 4.4 and 4.6, and the two course lectures on number theory for RSA.
