# SSH key test fixtures

Demo keys for the tests of `core/src/ssh.rs`. They protect nothing and are used nowhere else.

- `<type>` and `<type>.pub`: made by `ssh-keygen -t <type> -N "" -C demo-<type>@passyble.test` (Windows OpenSSH
  9.5p2), for ed25519, ECDSA P-256, P-384, P-521 and RSA 2048.
- `<type>_enc`: the same with the passphrase `correct horse battery` and `-a 4` (few bcrypt rounds keep the tests
  fast). `ed25519_enc16` uses ssh-keygen's default of 16 rounds.
- `p256_pkcs8.pem`, `ed25519_pkcs8.pem`: PKCS#8 keys from `openssl genpkey`; `p256_sec1.pem` is the P-256 key as
  `openssl ec` writes it (SEC1, `BEGIN EC PRIVATE KEY`). Their `.pub` files come from `ssh-keygen -y` (P-256) and
  from the raw public key (ed25519, which this ssh-keygen can't read from PKCS#8).
- `fingerprints.txt`: `ssh-keygen -lf <file>.pub` for every key, the file name first.
