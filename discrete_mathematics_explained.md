# Discrete Mathematics Concepts Used in This Project

This project is a password manager with a security-analysis engine, KDF-based key derivation, encrypted vault storage, and password-strength evaluation. Although the app is built as a practical software system, it relies heavily on discrete mathematics and cryptographic concepts that can be explained through mathematics.

The key ideas used here are:

- Counting and combinatorics
- Exponentiation and logarithms
- Probability and the birthday paradox
- Hashing and collision resistance
- Key derivation functions (KDFs)
- Modular arithmetic and finite sets
- Entropy and information theory
- Authentication and security model reasoning

Below is a deep explanation of each concept, the formula, and how it is applied in this project.

---

## 1. Combinatorics and Keyspace Calculation

### Concept
Combinatorics is the branch of discrete mathematics that counts possible arrangements or selections. In password security, the most important counting concept is the keyspace.

The keyspace of a password is the total number of possible values a password could have, given the allowed characters and the password length.

### Formula
If:
- N = number of possible characters in the characters set used
- L = password length

then the total keyspace is:

K = N^L

This is the foundation of password brute-force analysis.

### Why this matters
A password with more possible character choices and more length has a much larger search space, making it harder to guess.

### How this project applies it
The project computes the password character space from character classes such as:
- lowercase letters: 26
- uppercase letters: 26
- digits: 10
- symbols: 32
- space: 1
- unicode: 128 conservative estimate

The function in the project calculates the sizes of the classes that are actually present in the password and sums them:

N = sum of sizes of all character classes present

Then it computes:

K = N^L

This is implemented in the frontend logic in the file:
- frontend/src/security/charset.js
- frontend/src/security/math.js
- frontend/src/security/analyzePassword.js

The project specifically states this in code comments:

- Keyspace: K = N^L
- Entropy: H = L · log2(N)
- Collision probability: P ≈ 1 - e^(-(n(n-1)/2N))

This means the analysis engine treats password strength as a combinatorial problem: the larger the set of possible passwords, the harder it is to guess.

### Example
If a password uses lowercase + digits and has length 8:
- N = 26 + 10 = 36
- K = 36^8

This is huge: about 2.8 × 10^12 possibilities.

The real project uses the exact character classes present in the password, not just a generic assumption. That makes the estimate more realistic.

---

## 2. Logarithms and Entropy

### Concept
A logarithm answers the question: "How many times do I need to multiply a base to reach a value?"

In password analysis, we use base 2 logarithms because information is measured in bits.

### Formula
Entropy in bits is:

H = L · log2(N)

where:
- H = entropy in bits
- L = password length
- N = character space size

This is also written as:

H = log2(N^L)

### Why this matters
Entropy estimates how many bits of uncertainty are present in the password. It measures the theoretical effort required to guess the password if the attacker tries every candidate uniformly.

### How this project applies it
The project directly computes entropy using the formula above.

The file frontend/src/security/math.js contains:

- entropyBits(N, L) = L * Math.log2(N)

and it is used in the main password analysis engine:

- frontend/src/security/analyzePassword.js

The project also calculates security thresholds such as:
- very weak: below 28 bits
- weak: below 40 bits
- fair: below 60 bits
- strong: 60+ bits
- very strong: 80+ bits

These thresholds are defined in:
- frontend/src/security/strength.js

### Interpretation
If a password has 60 bits of entropy, the number of possible passwords is roughly 2^60. That is a very large search space and generally considered strong against brute-force attempts.

### Deep point
The project does not use a simplistic score. Instead, it computes entropy from the actual keyspace and then applies human-pattern checks, breach status, reuse, and other practical factors. That makes the result more realistic than raw combinatorics alone.

---

## 3. Exponential Growth and Keyspace Size

### Concept
Exponential growth is when quantities multiply repeatedly. In password security, each extra character multiplies the total number of possibilities by N.

### Formula
For each additional character:

K_new = K_old × N

For a password of length L:

K = N^L

### Why this matters
Each extra character greatly increases work for attackers, because the search space grows exponentially.

### How this project applies it
The project treats length as a major influence on password strength.

It uses:
- characterSpace = total possible alphabet size for present character classes
- keyspace(N, L) = BigInt(N) ** BigInt(L)

This is important because big keyspaces exceed normal floating-point limits. The code explicitly notes that:

- 95^40 > 10^79
- 95^156 > 1.8 × 10^308

So the project uses BigInt to avoid overflow.

This is a very important discrete mathematics idea: exact integer arithmetic is needed when values become astronomically large.

### Example
A password of length 12 from a 95-character printable ASCII space has:

K = 95^12

This is astronomically large, far beyond typical machine floating-point ranges.

The project solves this by representing keyspace with BigInt and then using logarithms to keep values manageable in UI displays.

---

## 4. Probability and the Birthday Paradox

### Concept
The birthday paradox is a classic probability result stating that collisions happen much sooner than expected when you sample enough values from a finite space.

Even though there are many possible birthdays, collisions appear surprisingly early among enough people.

### Formula
For a set of size N, the probability of at least one collision among n independent draws is approximately:

P ≈ 1 - e^(-n(n-1) / (2N))

This is the standard birthday bound approximation.

### Why this matters
It tells us that a small number of samples can already produce a nontrivial chance of collision in a large but finite search space.

### How this project applies it
The project calculates collision probability in the math utility:

- frontend/src/security/math.js

The function is named:

- collisionProbability(n, log10N)

It estimates the probability that two or more users out of n samples share the same password, assuming the password is drawn uniformly from a keyspace of size N.

This is used in the analysis output to estimate how likely a repeated or popular password is to collide across users.

### Deep explanation
The code notes:

- x = n(n-1) / (2N)
- P = 1 - e^(-x)

It then calculates in log domain for numerical stability because very small probabilities are hard to represent in standard floating-point arithmetic.

The project even includes a special case for tiny x:

- if x is extremely small, P ≈ x

This is a standard numerical-analysis optimization and demonstrates solid mathematical reasoning.

### Example
Suppose a password space has size N and 1,000,000 users choose randomly. The chance that at least two users pick the same password is not negligible if the keyspace is small.

This is especially relevant to password reuse and weak passwords. The project uses the theoretical probability for the password’s keyspace size and user count to quantify collision risk.

---

## 5. BigInt and Exact Discrete Arithmetic

### Concept
Discrete mathematics often relies on exact integers rather than approximate floating-point numbers.

When passwords are analyzed, keyspaces may become extremely large. Regular JavaScript Number values lose precision beyond a certain size.

### Formula
Exact arithmetic is done with integer exponentiation:

K = BigInt(N) ** BigInt(L)

### Why this matters
Normal floating-point values cannot represent extremely large integers exactly. For password security, exact value comparison matters when computing enormous keyspaces.

### How this project applies it
The project explicitly avoids using IEEE-754 floating-point for keyspace size and instead uses BigInt.

The code in frontend/src/security/math.js states:

- "Keyspaces overflow IEEE-754 doubles quickly ... so K is computed exactly with BigInt"

This is a key discrete-math practice: represent domain sizes exactly when dealing with combinational counts.

### Why it is necessary
A search space can exceed 10^308, which is beyond the normal Number range. Using BigInt ensures:
- no overflow
- exact count of theoretical password possibilities
- correct logarithmic conversion later

---

## 6. Hashing and Collision Resistance

### Concept
Hashing is a deterministic function that maps arbitrary input to a fixed-length output.

A cryptographic hash should be easy to compute but hard to reverse, and collisions should be rare.

### Formula
A general hash function behaves like:

H = hash(M)

where M is the message or password.

A strong hash has the property that:

- H(M) is fast to compute
- reversing M from H(M) is computationally infeasible
- different M values rarely produce the same H(M)

### Why this matters
Passwords are not stored in plain text. Instead, the system derives security keys and checks known breached values using hashes.

### How this project applies it
The backend uses:
- PBKDF2-HMAC-SHA256 for password-to-key derivation
- AES-256-GCM for encryption

The frontend performs password checks against HIBP using SHA-1 prefix matching, which is a classic password-breach lookup approach.

The project includes utilities such as:
- frontend/src/security/sha1.js
- backend/tests/test_hibp.py

The HIBP check uses a SHA-1 digest of the password, then only checks the prefix, which is a standard privacy-preserving method.

### Important point about security
Hashing is not the same as encryption. Encryption is reversible with a key; hashing is one-way. In this project, passwords are used to derive encryption keys, and password breach checks use a hashed representation that is safe to search without exposing the full password value.

---

## 7. Key Derivation Function (KDF)

### Concept
A KDF takes a secret (such as a PIN or password) and a salt and produces a cryptographic key for later use. KDFs are designed to be computationally expensive, making brute-force attacks difficult.

### Formula
A typical KDF is:

K = PBKDF2(password, salt, iterations)

where:
- password = secret input
- salt = random per-user or per-vault value
- iterations = work factor
- K = derived cryptographic key

### Why this matters
A password is not stored directly as a key. Instead, the system derives a key using a salt and iteration count. This makes brute-force guessing harder and prevents precomputed dictionary attacks.

### How this project applies it
The backend file:
- backend/services/kdf.py

contains:

- PBKDF2-HMAC-SHA256
- salt length: 128 bits
- key length: 256 bits

The actual code is:

kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=salt, iterations=iterations)
return kdf.derive(secret.encode("utf-8"))

The project comments say:

- PIN --PBKDF2-HMAC-SHA256(salt, iterations)--> KEK

This means the PIN is not stored in plain form and cannot be directly used as a key without the KDF process.

### Deep explanation
The KDF is deliberately slow. The iteration count increases the cost of guessing. This is the discrete-math/security concept of workload amplification: the system chooses a parameter that raises the computing cost of each attempted guessed secret.

This is also why the project stores the iteration count with the salt, so older vaults can be re-keyed or strengthened later without breaking compatibility.

---

## 8. Salt and Randomness

### Concept
A salt is a random value added to a password or secret before hashing or key derivation.

### Formula
Salt does not have a mathematical formula in the sense of an algebraic equation, but conceptually:

derived_key = KDF(password, salt, iterations)

where salt is unique for each vault.

### Why this matters
Salt prevents repeated passwords from deriving the same key across different vaults and blocks rainbow-table style attacks.

### How this project applies it
The backend generates a random 128-bit salt for each vault:

- backend/services/kdf.py

The code comment says:

- "PBKDF2-HMAC-SHA256 with a per-vault random 128-bit salt"

This is critical because if two users share the same PIN or password, they still derive different keys if they have different salts.

### Deep point
A salt is not a secret; it is randomness used to ensure uniqueness. Its purpose is to break equality across users and make precomputation less effective.

---

## 9. AES-256-GCM and Finite-Field Encryption

### Concept
AES-256-GCM is a modern authenticated encryption scheme. It combines:
- AES block cipher with 256-bit key
- Galois/Counter Mode (GCM)
- authentication tag for integrity

### Formula
The encryption is conceptually:

(ciphertext, tag) = AES-GCM(key, nonce, plaintext, aad)

Where:
- key = 256-bit key
- nonce = 96-bit random value
- plaintext = data to encrypt
- aad = associated data used for integrity binding

### Why this matters
It provides both confidentiality and integrity. The system can tell if data has been tampered with.

### How this project applies it
The project uses AES-256-GCM in:
- backend/services/encryption.py
- backend/services/vault_service.py

The code says:

- Every encryption uses a fresh random 96-bit nonce
- GCM tag authenticates both ciphertext and AAD

The project uses:

- KEK (256-bit) to wrap the vault key
- vault key to encrypt each credential payload

The encryption wrapper is conceptually:

KEK --AES-256-GCM--> wraps a random 256-bit vault key

This is a layered encryption model used for secure vault storage.

### Deep explanation
The use of an authentication tag is a discrete cryptographic concept: instead of only encrypting, the system ensures that tampering will be detected. This is essential because ciphertext without integrity checking can be modified without detection.

---

## 10. Birthday Bound and Nonce Reuse

### Concept
A nonce is a random value used once. In many stream-like or counter-based encryption systems, reusing a nonce with the same key is dangerous because it leaks structure.

The birthday bound is a probabilistic result that shows how many random values can be generated before collisions become likely.

### Formula
The probability of nonce collision among m encryptions under a key is roughly:

P ≈ m^2 / 2^n

for n-bit nonce length.

For 96-bit nonces:

P ≈ m^2 / 2^96

This is negligible for realistic vault sizes.

### Why this matters
If the same nonce is reused with the same key, a cryptographic system can become much weaker.

### How this project applies it
The code comments in backend/services/encryption.py explicitly explain:

- A 96-bit nonce has negligible chance of repeating for fewer than 2^32 encryptions under one key

The project chooses a fresh nonce for every encryption and never reuses it with the same key.

This is mathematically sound and is a direct application of the birthday bound.

---

## 11. Finite Sets and Character Classes

### Concept
Discrete mathematics often works with finite sets of values. Character sets such as uppercase letters, digits, and symbols are finite sets.

### Formula
If a password uses character classes C1, C2, ... Ck, and each class has size siz(Ci), then the total alphabet is:

N = sum(size(Ci))

for the classes that appear in the password.

### Why this matters
Password strength depends on the size of the allowed character set.

### How this project applies it
The project defines finite sets:
- lowercase = 26
- uppercase = 26
- digits = 10
- symbols = 32
- space = 1
- unicode = 128 conservative estimate

This is implemented in:
- frontend/src/security/charset.js

The project then chooses only the classes present in the user password and sums them. This is precisely a discrete mathematics model of a finite alphabet.

---

## 12. Information Theory and Bit Security

### Concept
Information theory studies how much uncertainty or information is contained in a message or system.

A password’s uncertainty can be measured in bits.

### Formula
The number of bits of information is related to the number of possible outcomes:

bits = log2(number_of_outcomes)

When a password has length L and alphabet size N, the theoretical information content is:

H = L · log2(N)

### Why this matters
This is the mathematical basis for the concept of entropy in passwords.

### How this project applies it
The project treats password strength as a function of information content. A password is stronger when it contains more bits of uncertainty.

This is reflected in the threshold system:
- 28 bits = very weak
- 40 bits = weak
- 60 bits = fair
- 80 bits = very strong

The design in frontend/src/security/strength.js uses these entropy cutoffs to classify passwords.

### Deep explanation
This links combinatorics, logarithms, and practical security together into a single model: the more choices the password contains, the more information it carries, and the more work required to guess it.

---

## 13. Brute-Force Cost Estimation

### Concept
Brute-force cost is the amount of effort needed to test all candidate values in a search space.

### Formula
If the search space is K and the attacker tries r guesses per second, then the time is approximately:

T ≈ K / r

The project simplifies this to a log-scale estimate:

crackTimeLog10 = log10(K/2) - log10(r)

with r = 10^10 guesses/second.

### Why this matters
This is a practical interpretation of complexity. It tells how long a very fast attacker would need to crack a password.

### How this project applies it
In frontend/src/security/analyzePassword.js the code defines:

- GUESSES_PER_SECOND_LOG10 = 10

Then:

crackTimeLog10 = log10K - log10(2) - GUESSES_PER_SECOND_LOG10

This means the project estimates the time to brute-force a password under a fast-hash GPU rig model.

The reason for dividing by 2 is that the expected search time is roughly half the full keyspace before hitting the target.

---

## 14. Human-Pattern Detection and Predictability

### Concept
Even if a password has large theoretical entropy, real-world users often choose predictable patterns, so the true security can be lower.

This is not a pure discrete-math formula, but it is a logic-based model of reducing effective entropy due to human design patterns.

### How this project applies it
The project checks for patterns such as:
- common password shapes
- repeated sequences
- dictionary words
- keyboard patterns
- weak constructions

The logic is stored in:
- frontend/src/security/patterns.js

The strength engine reduces the rating if a password matches predictable patterns.

This is an important project design: security is not just theoretical keyspace; it is also practical resistance to human-chosen weaknesses.

---

## 15. Reuse and Risk Analysis

### Concept
Probability and combinatorics also apply to account reuse. If a password is reused across multiple accounts, the security impact is multiplied.

### Formula
This is not a single formula, but the logic is:

risk = (one account is compromised) × (number of repeated uses)

### Why this matters
If a password is reused, the adversary can attack every account and the breach impact compounds.

### How this project applies it
The project checks whether the same password is used in multiple saved accounts.

This is represented in:
- frontend/src/security/analyzePassword.js

It uses:
- reuseCount
- reused = reuseCount > 1

The project then classifies the password as higher risk if it is reused.

This is a practical application of multiplicative risk, not just individual password entropy.

---

## 16. HIBP Checking and Hash Prefix Matching

### Concept
Known-breach lookup uses a hash of the password, not the password itself.

### Formula
If password P is hashed with SHA-1:

H = SHA1(P)

Then only the first 5 characters of the hex digest are queried against a breach database.

### Why this matters
This lets the client check whether a password is known in a breach without transmitting the full password in plain form.

### How this project applies it
The project’s frontend uses SHA-1 hex computation and sends the 5-character prefix to the breach lookup API.

Relevant file:
- frontend/src/security/sha1.js
- frontend/src/security/hibp.js

This is an application of:
- hashing
- prefix search
- data minimization

The principle is privacy-preserving breach lookup: the server receives only a prefix, and the client verifies the exact suffix locally.

---

## 17. Security Model: Combined Real-World Signals

### Concept
The project does not rely on a single mathematical measurement. It combines several independent signals:

- keyspace size
- entropy
- collision risk
- human pattern detection
- account reuse
- HIBP breach status

### Formula
This is not a single closed-form formula, but the logic is:

overall_security = min(mathematical_strength, practical_security, breach_status, reuse_risk)

The project effectively treats the weakest signal as the decisive risk indicator.

### How this project applies it
This is implemented in:
- frontend/src/security/strength.js

The code does the following:
- compute intrinsic strength using entropy and patterns
- then combine breach and reuse information
- the worst applicable rule wins

This reflects the principle that theoretical strength alone is not enough in practice.

---

## Summary of Main Discrete-Mathematics Concepts in This Project

1. Combinatorics and keyspace counting
   - Formula: K = N^L

2. Logarithms and entropy
   - Formula: H = L · log2(N)

3. Birthday paradox / collision probability
   - Formula: P ≈ 1 - e^(-n(n-1)/(2N))

4. BigInt exact arithmetic
   - Used to avoid floating-point overflow in giant keyspaces

5. Probability and risk modeling
   - Used in collision and reuse analysis

6. Hash functions and SHA-1 prefix matching
   - Used for HIBP breach checks

7. KDF and salts
   - Formula: K = PBKDF2(password, salt, iterations)

8. AES-GCM authenticated encryption
   - Encryption function: (ciphertext, tag) = AES-GCM(key, nonce, plaintext, aad)

9. Finite character sets and alphabet design
   - N = sum of sizes of character classes present

10. Information theory
   - Bits of uncertainty measured by log2 of possible outcomes

11. Brute-force time estimation
   - Approximate formula: T ≈ K / r

---

## Final Conclusion

This project uses discrete mathematics in a deeply practical way. It is not only a software app; it is a real-world application of number theory, combinatorics, probability, information theory, and cryptographic mathematics.

The central mathematical model is:

- estimate the password’s keyspace
- convert that keyspace to entropy in bits
- estimate collision probability
- compare against realistic time and breach risk
- combine that with pattern, reuse, and breach data to produce a security rating

This is exactly how modern password-security systems bridge abstract mathematics with real-world security analysis.

The implementation is grounded in project files such as:
- frontend/src/security/math.js
- frontend/src/security/analyzePassword.js
- frontend/src/security/charset.js
- frontend/src/security/strength.js
- backend/services/kdf.py
- backend/services/encryption.py
- backend/services/vault_service.py

These files show how discrete mathematics is turned into working cryptographic and security logic for a real password manager.

######################################################

## Short concise version

This project uses several key Discrete Mathematics and security concepts:

### 1. Combinatorics / Keyspace
The number of possible passwords is calculated as:

K = N^L

where:
- N = number of possible characters in the character set
- L = password length

This is used to estimate how many possible password combinations exist.

### 2. Logarithms / Entropy
Password strength is measured in bits using:

H = L × log2(N)

This tells how much “uncertainty” or randomness is in the password. More entropy means harder to guess.

### 3. Exponential Growth
Each added character multiplies the possible combinations by N. This is why longer passwords are much stronger.

### 4. Probability / Birthday Paradox
The project estimates collision risk with:

P ≈ 1 − e^(-(n(n−1) / 2N))

This is used to estimate how likely it is that two people might choose the same password or that a password collides in a set of users.

### 5. BigInt / Exact Arithmetic
Since keyspaces can become extremely large, the project uses BigInt to avoid floating-point overflow when calculating huge values.

### 6. Hashing
Hash functions turn input data into fixed-length values. In this project, SHA-1 is used for HIBP breach checks:

H = SHA1(password)

The project checks only a prefix of the hash to protect privacy while still identifying known breached passwords.

### 7. Key Derivation Function (KDF)
The project uses PBKDF2-HMAC-SHA256:

K = PBKDF2(password, salt, iterations)

This makes password guessing expensive by adding a random salt and iterative computation.

### 8. Salt
A salt is a random value added before key derivation, so identical passwords do not produce the same derived key across different vaults.

### 9. AES-256-GCM Encryption
The vault uses authenticated encryption:

(ciphertext, tag) = AES-GCM(key, nonce, plaintext, aad)

This provides:
- confidentiality (secret data is encrypted)
- integrity (tampering is detected)

### 10. Information Theory
The project treats password strength as information content in bits. The more possible outcomes, the more uncertainty, and therefore the stronger the password.

### 11. Brute-force Time Estimation
The project estimates attack time using the theoretical search space size and attack speed:

T ≈ K / r

This helps estimate how long a password might take to crack under a high-speed brute-force attack.

---

## In one sentence
The project mainly uses combinatorics, logarithms, probability, hashing, KDFs, and encryption mathematics to model password strength, estimate attack difficulty, and securely protect vault data.

If you want, I can also format this as a polished short report or bullet points for assignment submission.